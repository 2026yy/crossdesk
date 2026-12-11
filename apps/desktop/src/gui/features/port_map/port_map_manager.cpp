#include "features/port_map/port_map_manager.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <utility>
#include <vector>

#include "rd_log.h"
#include "runtime/gui_runtime.h"
#include "runtime/peer_transport.h"
#include <stream_names.h>

namespace crossdesk {
namespace {
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
constexpr size_t kChunk = 32 * 1024;
constexpr int kMaxRules = 32;
constexpr int kMaxConns = 64;

#ifdef _WIN32
using socket_t = SOCKET;
using pollfd = WSAPOLLFD;
constexpr socket_t kInvalid = INVALID_SOCKET;
struct WsaGuard {
  WsaGuard() { WSADATA data{}; WSAStartup(MAKEWORD(2, 2), &data); }
  ~WsaGuard() { WSACleanup(); }
};
int LastSocketError() { return WSAGetLastError(); }
bool WouldBlock(int error) { return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS; }
void CloseSocket(socket_t& sock) { if (sock != kInvalid) { closesocket(sock); sock = kInvalid; } }
void SetNonBlock(socket_t sock) { u_long on = 1; ioctlsocket(sock, FIONBIO, &on); }
int SendFlags() { return 0; }
#else
using socket_t = int;
constexpr socket_t kInvalid = -1;
struct WsaGuard {};
int LastSocketError() { return errno; }
bool WouldBlock(int error) { return error == EAGAIN || error == EWOULDBLOCK || error == EINPROGRESS; }
void CloseSocket(socket_t& sock) { if (sock != kInvalid) { ::close(sock); sock = kInvalid; } }
void SetNonBlock(socket_t sock) { fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK); }
int SendFlags() {
#ifdef MSG_NOSIGNAL
  return MSG_NOSIGNAL;
#else
  return 0;
#endif
}
#endif

void SetNoDelay(socket_t sock) {
  int on = 1;
  setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&on), sizeof(on));
#ifndef _WIN32
#ifdef SO_NOSIGPIPE
  setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
#endif
}

int ReadSome(socket_t sock, char* buf, int cap) {
  const int n = recv(sock, buf, cap, 0);
  if (n > 0) return n;
  if (n == 0) return 0;
  return WouldBlock(LastSocketError()) ? -1 : -2;
}

int WriteSome(socket_t sock, const char* data, int len) {
  const int n = send(sock, data, len, SendFlags());
  if (n >= 0) return n;
  return WouldBlock(LastSocketError()) ? -1 : -2;
}

std::vector<uint8_t> EncodeFrame(uint32_t conn, bool fin, const uint8_t* data, size_t size) {
  std::vector<uint8_t> frame(5 + size);
  frame[0] = static_cast<uint8_t>(conn);
  frame[1] = static_cast<uint8_t>(conn >> 8);
  frame[2] = static_cast<uint8_t>(conn >> 16);
  frame[3] = static_cast<uint8_t>(conn >> 24);
  frame[4] = fin ? 1 : 0;
  if (size) std::memcpy(frame.data() + 5, data, size);
  return frame;
}

bool DecodeFrame(const uint8_t* bytes, size_t size, uint32_t& conn, bool& fin,
                 const uint8_t*& data, size_t& len) {
  if (size < 5) return false;
  conn = static_cast<uint32_t>(bytes[0]) | (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) | (static_cast<uint32_t>(bytes[3]) << 24);
  fin = (bytes[4] & 1) != 0;
  data = bytes + 5;
  len = size - 5;
  return true;
}

void CheckFrames() {
  const uint8_t payload[] = {1, 2, 9};
  const auto frame = EncodeFrame(0x01020304, true, payload, 3);
  uint32_t conn = 0;
  bool fin = false;
  const uint8_t* data = nullptr;
  size_t len = 0;
  if (!DecodeFrame(frame.data(), frame.size(), conn, fin, data, len) ||
      conn != 0x01020304 || !fin || len != 3 || data[2] != 9)
    LOG_ERROR("port map frame self-check failed");
}

bool ValidHost(const std::string& host) {
  if (host.empty() || host.size() > 253) return false;
  return std::none_of(host.begin(), host.end(), [](unsigned char c) {
    return c <= 32 || c == 127;
  });
}

bool ValidPort(int port) { return port >= 1 && port <= 65535; }

std::string Trim(std::string text) {
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) text.erase(text.begin());
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
  return text;
}

const char* ConnectError(int error) {
#ifdef _WIN32
  if (error == WSAECONNREFUSED) return "refused";
  if (error == WSAETIMEDOUT || error == WSAEHOSTUNREACH || error == WSAENETUNREACH) return "timeout";
#else
  if (error == ECONNREFUSED) return "refused";
  if (error == ETIMEDOUT || error == EHOSTUNREACH || error == ENETUNREACH) return "timeout";
#endif
  return "fail";
}
}  // namespace

struct PortMapManager::Core {
  struct Desired {
    std::string rule, host;
    int local = 0, port = 0;
  };
  struct Listener {
    std::string peer, rule, host;
    int local = 0, port = 0;
    socket_t sock = kInvalid;
  };
  struct Conn {
    uint32_t id = 0;
    std::string peer, rule, host;
    int port = 0;
    bool dial = false, probe = false, open = false, sent_fin = false, got_fin = false;
    socket_t sock = kInvalid;
    int fails = 0;
    std::vector<uint8_t> outbox, pending;
    std::deque<std::vector<uint8_t>> to_wire;
    Clock::time_point deadline{};
  };
  struct ProbeWait {
    std::string peer, rule;
    Clock::time_point deadline;
  };

  explicit Core(GuiRuntime& owner) : owner_(owner) {
    CheckFrames();
#ifdef _WIN32
    wake_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(wake_, reinterpret_cast<sockaddr*>(&local), sizeof(local));
    int len = sizeof(wake_addr_);
    getsockname(wake_, reinterpret_cast<sockaddr*>(&wake_addr_), &len);
    SetNonBlock(wake_);
#else
    pipe(wake_pipe_);
    SetNonBlock(wake_pipe_[0]);
    SetNonBlock(wake_pipe_[1]);
#endif
    thread_ = std::thread([this] { Loop(); });
  }

  ~Core() { Stop(); }

  void Stop() {
    {
      std::lock_guard lock(queue_mu_);
      stopping_ = true;
    }
    Wake();
    if (thread_.joinable()) thread_.join();
#ifdef _WIN32
    CloseSocket(wake_);
#else
    CloseSocket(wake_pipe_[0]);
    CloseSocket(wake_pipe_[1]);
#endif
  }

  void Wake() {
#ifdef _WIN32
    if (wake_ == kInvalid) return;
    char byte = 1;
    sendto(wake_, &byte, 1, 0, reinterpret_cast<sockaddr*>(&wake_addr_), sizeof(wake_addr_));
#else
    if (wake_pipe_[1] == kInvalid) return;
    char byte = 1;
    ::write(wake_pipe_[1], &byte, 1);
#endif
  }

  void Post(std::function<void()> job) {
    {
      std::lock_guard lock(queue_mu_);
      if (stopping_) return;
      jobs_.push_back(std::move(job));
    }
    Wake();
  }

  int Send(const std::string& peer, const char* label, const std::string& bytes) {
    if (auto props = owner_.FindRemoteSession(peer)) {
      std::shared_ptr<PeerEventHandler> events;
      MiniRtcPeerPtr* rtc = nullptr;
      {
        std::shared_lock lock(owner_.remote_sessions_mutex_);
        events = props->peer_events_;
        rtc = props->peer_;
      }
      if (!rtc || !events || props->closing_) return -1;
      auto callback = events->EnterCallback();
      if (!callback || !events->DataAllowed()) return -1;
      const auto wire = events->WireId(peer);
      return PeerSendReliableDataFrameToPeer(rtc, bytes.data(), bytes.size(), label,
                                             wire.data(), wire.size());
    }
    return owner_.SendControllerData(peer, bytes.data(), bytes.size(), label);
  }

  void SendControl(const std::string& peer, const Json& message) {
    const auto text = message.dump();
    Send(peer, kControlStream, text);
  }

  void EnsurePeer(const std::string& remote) const {
    if (!owner_.config_center_ || loaded_.count(remote)) return;
    loaded_.insert(remote);
    const auto text = owner_.config_center_->GetPortMapRules(remote);
    const auto parsed = Json::parse(text, nullptr, false);
    if (!parsed.is_array()) return;
    auto& rules = rules_[remote];
    for (const auto& item : parsed) {
      if (!item.is_object()) continue;
      Rule rule;
      rule.id = item.value("id", "");
      rule.name = item.value("name", "");
      rule.host = item.value("host", "");
      rule.local_port = item.value("local", 0);
      rule.port = item.value("port", 0);
      rule.enabled = item.value("enabled", false);
      if (!rule.id.empty() && ValidHost(rule.host) && ValidPort(rule.local_port) && ValidPort(rule.port))
        rules.push_back(std::move(rule));
    }
  }

  void Persist(const std::string& remote) {
    if (!owner_.config_center_) return;
    Json rules = Json::array();
    for (const auto& rule : rules_[remote]) {
      rules.push_back({{"id", rule.id}, {"name", rule.name}, {"host", rule.host},
                       {"local", rule.local_port}, {"port", rule.port}, {"enabled", rule.enabled}});
    }
    owner_.config_center_->SetPortMapRules(remote, rules.dump());
  }

  void Publish(const std::string& remote) {
    if (!attached_.count(remote)) return;
    if (known_.count(remote) && !known_[remote]) return;
    std::vector<Desired> desired;
    for (const auto& rule : rules_[remote]) {
      if (!rule.enabled) continue;
      desired.push_back({rule.id, rule.host, rule.local_port, rule.port});
    }
    Post([this, remote, desired = std::move(desired)] { Reconcile(remote, desired); });
  }

  std::string Key(const std::string& peer, uint32_t id) const {
    return peer + ":" + std::to_string(id);
  }

  void SetLive(const std::string& peer, const std::string& rule, const std::string& status) {
    std::lock_guard lock(mu_);
    live_[peer + "\n" + rule] = status;
  }

  void Loop() {
    while (true) {
      std::deque<std::function<void()>> jobs;
      {
        std::lock_guard lock(queue_mu_);
        if (stopping_) break;
        jobs.swap(jobs_);
      }
      for (auto& job : jobs) job();
      {
        std::lock_guard lock(queue_mu_);
        if (stopping_) break;
      }
      PollOnce();
    }
    for (auto& [_, listener] : listeners_) CloseSocket(listener.sock);
    listeners_.clear();
    for (auto& [_, conn] : conns_) CloseSocket(conn.sock);
    conns_.clear();
  }

  socket_t WakeFd() const {
#ifdef _WIN32
    return wake_;
#else
    return wake_pipe_[0];
#endif
  }

  void DrainWake() {
    char buf[32];
#ifdef _WIN32
    while (recv(wake_, buf, sizeof(buf), 0) > 0) {}
#else
    while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {}
#endif
  }

  void PollOnce() {
    const auto now = Clock::now();
    Expire(now);
    std::vector<pollfd> fds;
    std::vector<std::string> owners;
    const auto add = [&](socket_t sock, short events, const std::string& owner) {
      if (sock == kInvalid) return;
      pollfd fd{};
      fd.fd = sock;
      fd.events = events;
      fds.push_back(fd);
      owners.push_back(owner);
    };
    add(WakeFd(), POLLIN, "wake");
    for (auto& [key, listener] : listeners_) add(listener.sock, POLLIN, "l:" + key);
    for (auto& [key, conn] : conns_) {
      if (conn.sock == kInvalid) continue;
      short events = 0;
      if (!conn.open && !conn.dial) events = POLLOUT;
      else {
        if (conn.outbox.size() < (1 << 20)) events = POLLIN;
        if (!conn.outbox.empty()) events = static_cast<short>(events | POLLOUT);
      }
      add(conn.sock, events, "c:" + key);
    }
    int timeout = 200;
    if (!probes_.empty() || std::any_of(conns_.begin(), conns_.end(), [](const auto& item) {
          return !item.second.open || !item.second.to_wire.empty() || !item.second.outbox.empty();
        }))
      timeout = 20;
#ifdef _WIN32
    WSAPoll(fds.data(), static_cast<ULONG>(fds.size()), timeout);
#else
    poll(fds.data(), fds.size(), timeout);
#endif
    for (size_t i = 0; i < fds.size(); ++i) {
      if (!fds[i].revents) continue;
      const auto& owner = owners[i];
      if (owner == "wake") DrainWake();
      else if (owner.rfind("l:", 0) == 0) Accept(owner.substr(2));
      else if (owner.rfind("c:", 0) == 0) OnConn(owner.substr(2), fds[i].revents);
    }
    FlushWire();
  }

  void Expire(Clock::time_point now) {
    for (auto it = probes_.begin(); it != probes_.end();) {
      if (now < it->deadline) { ++it; continue; }
      SetLive(it->peer, it->rule, "fail");
      it = probes_.erase(it);
    }
    std::vector<std::string> expired;
    for (const auto& [key, conn] : conns_) {
      if (conn.deadline.time_since_epoch().count() && now >= conn.deadline && !conn.open)
        expired.push_back(key);
    }
    for (const auto& key : expired) FailConn(key, "timeout");
  }

  void Reconcile(const std::string& peer, const std::vector<Desired>& desired) {
    std::set<std::string> keep;
    for (const auto& item : desired) keep.insert(item.rule);
    std::vector<std::string> drop;
    for (const auto& [key, listener] : listeners_)
      if (listener.peer == peer && !keep.count(listener.rule)) drop.push_back(key);
    for (const auto& key : drop) {
      CloseSocket(listeners_[key].sock);
      const auto rule = listeners_[key].rule;
      listeners_.erase(key);
      CloseRuleDials(peer, rule);
    }
    for (const auto& item : desired) {
      const auto key = peer + "\n" + item.rule;
      auto found = listeners_.find(key);
      if (found != listeners_.end() && found->second.local == item.local &&
          found->second.host == item.host && found->second.port == item.port &&
          found->second.sock != kInvalid)
        continue;
      if (found != listeners_.end()) {
        CloseSocket(found->second.sock);
        listeners_.erase(found);
        CloseRuleDials(peer, item.rule);
      }
      Listener listener;
      listener.peer = peer;
      listener.rule = item.rule;
      listener.host = item.host;
      listener.local = item.local;
      listener.port = item.port;
      listener.sock = Listen(item.local);
      listeners_[key] = listener;
      if (listener.sock == kInvalid) {
        SetLive(peer, item.rule, "busy");
        continue;
      }
      SetLive(peer, item.rule, "checking");
      SendControl(peer, {{"type", "port_map"}, {"op", "probe"}, {"rule", item.rule},
                         {"host", item.host}, {"port", item.port}});
      probes_.push_back({peer, item.rule, Clock::now() + std::chrono::seconds(3)});
    }
  }

  socket_t Listen(int port) {
    const socket_t sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == kInvalid) return kInvalid;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<uint16_t>(port));
    if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(sock, 16) != 0) {
      auto doomed = sock;
      CloseSocket(doomed);
      return kInvalid;
    }
    SetNonBlock(sock);
    return sock;
  }

  void CloseRuleDials(const std::string& peer, const std::string& rule) {
    std::vector<std::string> keys;
    for (const auto& [key, conn] : conns_)
      if (conn.peer == peer && conn.rule == rule && conn.dial) keys.push_back(key);
    for (const auto& key : keys) Finish(key, true);
  }

  void Accept(const std::string& key) {
    const auto found = listeners_.find(key);
    if (found == listeners_.end()) return;
    while (conns_.size() < kMaxConns) {
      const socket_t sock = accept(found->second.sock, nullptr, nullptr);
      if (sock == kInvalid) return;
      SetNonBlock(sock);
      SetNoDelay(sock);
      Conn conn;
      conn.id = ++next_conn_;
      conn.peer = found->second.peer;
      conn.rule = found->second.rule;
      conn.host = found->second.host;
      conn.port = found->second.port;
      conn.dial = true;
      conn.sock = sock;
      conn.deadline = Clock::now() + std::chrono::seconds(5);
      const auto id = Key(conn.peer, conn.id);
      SendControl(conn.peer, {{"type", "port_map"}, {"op", "open"}, {"conn", conn.id},
                              {"host", conn.host}, {"port", conn.port}});
      conns_.emplace(id, std::move(conn));
    }
  }

  void OnConn(const std::string& key, short revents) {
    auto found = conns_.find(key);
    if (found == conns_.end()) return;
    auto& conn = found->second;
    if (!conn.open) {
      if (revents & (POLLERR | POLLHUP)) { FailConn(key, "fail"); return; }
      int error = 0;
      socklen_t len = sizeof(error);
      getsockopt(conn.sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &len);
      if (error != 0) { FailConn(key, ConnectError(error)); return; }
      conn.open = true;
      conn.deadline = {};
      SetNoDelay(conn.sock);
      if (conn.probe) {
        SendControl(conn.peer, {{"type", "port_map"}, {"op", "probed"}, {"rule", conn.rule}, {"ok", true}});
        Finish(key, false);
        return;
      }
      if (!conn.dial)
        SendControl(conn.peer, {{"type", "port_map"}, {"op", "opened"}, {"conn", conn.id}, {"ok", true}});
    }
    if (revents & POLLOUT) FlushSocket(conn);
    if (revents & POLLIN) ReadSocket(key);
  }

  void FailConn(const std::string& key, const char* error) {
    auto found = conns_.find(key);
    if (found == conns_.end()) return;
    const auto conn = found->second;
    if (conn.probe) {
      SendControl(conn.peer, {{"type", "port_map"}, {"op", "probed"}, {"rule", conn.rule},
                              {"ok", false}, {"error", error}});
    } else if (!conn.dial && !conn.open) {
      SendControl(conn.peer, {{"type", "port_map"}, {"op", "opened"}, {"conn", conn.id},
                              {"ok", false}, {"error", error}});
    } else if (conn.dial && !conn.open) {
      SetLive(conn.peer, conn.rule, "fail");
    }
    Finish(key, false);
  }

  void Finish(const std::string& key, bool tell) {
    auto found = conns_.find(key);
    if (found == conns_.end()) return;
    if (tell && found->second.id)
      SendControl(found->second.peer, {{"type", "port_map"}, {"op", "close"}, {"conn", found->second.id}});
    CloseSocket(found->second.sock);
    conns_.erase(found);
  }

  void FlushSocket(Conn& conn) {
    while (!conn.outbox.empty()) {
      const int n = WriteSome(conn.sock, reinterpret_cast<char*>(conn.outbox.data()),
                              static_cast<int>(std::min(conn.outbox.size(), size_t{64 * 1024})));
      if (n > 0) conn.outbox.erase(conn.outbox.begin(), conn.outbox.begin() + n);
      else break;
    }
    if (conn.outbox.empty() && conn.got_fin) {
#ifdef _WIN32
      shutdown(conn.sock, SD_SEND);
#else
      shutdown(conn.sock, SHUT_WR);
#endif
    }
  }

  void ReadSocket(const std::string& key) {
    auto found = conns_.find(key);
    if (found == conns_.end() || found->second.probe) return;
    auto& conn = found->second;
    char buf[16 * 1024];
    while (conn.pending.size() + conn.to_wire.size() * kChunk < (1 << 20)) {
      const int n = ReadSome(conn.sock, buf, sizeof(buf));
      if (n == -1) return;
      if (n == -2 || n == 0) {
        QueueFrame(conn, nullptr, 0, true);
        conn.sent_fin = true;
        if (conn.got_fin || n == -2) Finish(key, false);
        return;
      }
      if (!conn.open && conn.dial) {
        conn.pending.insert(conn.pending.end(), buf, buf + n);
        continue;
      }
      QueueFrame(conn, reinterpret_cast<uint8_t*>(buf), static_cast<size_t>(n), false);
    }
  }

  void QueueFrame(Conn& conn, const uint8_t* data, size_t size, bool fin) {
    size_t offset = 0;
    do {
      const size_t n = std::min(kChunk, size - offset);
      conn.to_wire.push_back(EncodeFrame(conn.id, fin && offset + n == size, data ? data + offset : nullptr, n));
      offset += n;
      if (!data) break;
    } while (offset < size);
  }

  void FlushWire() {
    std::vector<std::string> dead;
    for (auto& [key, conn] : conns_) {
      while (!conn.to_wire.empty()) {
        const auto& frame = conn.to_wire.front();
        if (Send(conn.peer, kPortMapStream,
                 std::string(reinterpret_cast<const char*>(frame.data()), frame.size())) != 0) {
          if (++conn.fails > 50) dead.push_back(key);
          break;
        }
        conn.fails = 0;
        conn.to_wire.pop_front();
      }
    }
    for (const auto& key : dead) Finish(key, true);
  }

  void StartConnect(Conn conn) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* result = nullptr;
    if (getaddrinfo(conn.host.c_str(), std::to_string(conn.port).c_str(), &hints, &result) != 0 ||
        !result) {
      if (conn.probe)
        SendControl(conn.peer, {{"type", "port_map"}, {"op", "probed"}, {"rule", conn.rule},
                                {"ok", false}, {"error", "fail"}});
      else
        SendControl(conn.peer, {{"type", "port_map"}, {"op", "opened"}, {"conn", conn.id},
                                {"ok", false}, {"error", "fail"}});
      return;
    }
    const socket_t sock = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (sock == kInvalid) {
      freeaddrinfo(result);
      return;
    }
    SetNonBlock(sock);
    const int rc = connect(sock, result->ai_addr, static_cast<int>(result->ai_addrlen));
    freeaddrinfo(result);
    if (rc != 0 && !WouldBlock(LastSocketError())) {
      const auto error = LastSocketError();
      auto doomed = sock;
      CloseSocket(doomed);
      FailConnStore(conn, ConnectError(error));
      return;
    }
    conn.sock = sock;
    conn.deadline = Clock::now() + std::chrono::seconds(conn.probe ? 3 : 5);
    if (rc == 0) {
      conn.open = true;
      conn.deadline = {};
      SetNoDelay(sock);
      if (conn.probe) {
        SendControl(conn.peer, {{"type", "port_map"}, {"op", "probed"}, {"rule", conn.rule}, {"ok", true}});
        CloseSocket(conn.sock);
        return;
      }
      SendControl(conn.peer, {{"type", "port_map"}, {"op", "opened"}, {"conn", conn.id}, {"ok", true}});
    }
    conns_[Key(conn.peer, conn.id)] = std::move(conn);
  }

  void FailConnStore(const Conn& conn, const char* error) {
    if (conn.probe)
      SendControl(conn.peer, {{"type", "port_map"}, {"op", "probed"}, {"rule", conn.rule},
                              {"ok", false}, {"error", error}});
    else
      SendControl(conn.peer, {{"type", "port_map"}, {"op", "opened"}, {"conn", conn.id},
                              {"ok", false}, {"error", error}});
  }

  void Handle(const std::string& peer, const Json& message) {
    // A mistyped field must not escape this worker thread.
    try {
    const auto op = message.value("op", "");
    if (op == "probe") {
      if (!ValidHost(message.value("host", "")) || !ValidPort(message.value("port", 0))) {
        SendControl(peer, {{"type", "port_map"}, {"op", "probed"}, {"rule", message.value("rule", "")},
                           {"ok", false}, {"error", "invalid"}});
        return;
      }
      Conn conn;
      // Keep probe ids away from controller-chosen connection ids.
      conn.id = 0x80000000u | ++next_conn_;
      conn.peer = peer;
      conn.rule = message.value("rule", "");
      conn.host = message.value("host", "");
      conn.port = message.value("port", 0);
      conn.probe = true;
      StartConnect(std::move(conn));
      return;
    }
    if (op == "probed") {
      const auto rule = message.value("rule", "");
      std::erase_if(probes_, [&](const ProbeWait& probe) {
        return probe.peer == peer && probe.rule == rule;
      });
      SetLive(peer, rule, message.value("ok", false) ? "ok" : "fail");
      return;
    }
    if (op == "open") {
      const auto conn_id = message.value("conn", 0u);
      if (!conn_id || !ValidHost(message.value("host", "")) || !ValidPort(message.value("port", 0))) {
        SendControl(peer, {{"type", "port_map"}, {"op", "opened"}, {"conn", conn_id},
                           {"ok", false}, {"error", "invalid"}});
        return;
      }
      if (conns_.count(Key(peer, conn_id)) || conns_.size() >= kMaxConns) return;
      Conn conn;
      conn.id = conn_id;
      conn.peer = peer;
      conn.host = message.value("host", "");
      conn.port = message.value("port", 0);
      StartConnect(std::move(conn));
      return;
    }
    if (op == "opened") {
      const auto key = Key(peer, message.value("conn", 0u));
      auto found = conns_.find(key);
      if (found == conns_.end()) return;
      if (!message.value("ok", false)) {
        SetLive(peer, found->second.rule, "fail");
        Finish(key, false);
        return;
      }
      found->second.open = true;
      found->second.deadline = {};
      if (!found->second.pending.empty()) {
        QueueFrame(found->second, found->second.pending.data(), found->second.pending.size(), false);
        found->second.pending.clear();
      }
      return;
    }
    if (op == "close" || op == "closed") {
      Finish(Key(peer, message.value("conn", 0u)), false);
    }
    } catch (const Json::exception&) {
    }
  }

  void OnFrame(const std::string& peer, std::vector<uint8_t> bytes) {
    uint32_t conn_id = 0;
    bool fin = false;
    const uint8_t* data = nullptr;
    size_t len = 0;
    if (!DecodeFrame(bytes.data(), bytes.size(), conn_id, fin, data, len)) return;
    auto found = conns_.find(Key(peer, conn_id));
    if (found == conns_.end() || found->second.probe || !found->second.open) return;
    if (len) {
      if (found->second.outbox.size() + len > (1 << 20)) { Finish(Key(peer, conn_id), true); return; }
      found->second.outbox.insert(found->second.outbox.end(), data, data + len);
      FlushSocket(found->second);
    }
    if (fin) {
      found->second.got_fin = true;
      FlushSocket(found->second);
      if (found->second.sent_fin) Finish(Key(peer, conn_id), false);
    }
  }

  void ClosePeer(const std::string& peer) {
    std::vector<std::string> listeners, conns;
    for (const auto& [key, listener] : listeners_)
      if (listener.peer == peer) listeners.push_back(key);
    for (const auto& key : listeners) {
      CloseSocket(listeners_[key].sock);
      listeners_.erase(key);
    }
    for (const auto& [key, conn] : conns_)
      if (conn.peer == peer) conns.push_back(key);
    for (const auto& key : conns) Finish(key, false);
    std::erase_if(probes_, [&](const ProbeWait& probe) { return probe.peer == peer; });
  }

  GuiRuntime& owner_;
  WsaGuard wsa_;
  mutable std::mutex mu_;
  mutable std::map<std::string, std::vector<Rule>> rules_;
  mutable std::map<std::string, bool> known_;
  mutable std::set<std::string> attached_, loaded_;
  mutable std::map<std::string, std::string> live_;
  std::mutex queue_mu_;
  std::deque<std::function<void()>> jobs_;
  bool stopping_ = false;
  std::thread thread_;
#ifdef _WIN32
  socket_t wake_ = kInvalid;
  sockaddr_in wake_addr_{};
#else
  socket_t wake_pipe_[2] = {kInvalid, kInvalid};
#endif
  std::map<std::string, Listener> listeners_;
  std::map<std::string, Conn> conns_;
  std::vector<ProbeWait> probes_;
  uint32_t next_conn_ = 1;
  uint32_t rule_seq_ = 1;
};

PortMapManager::PortMapManager(GuiRuntime& owner) : owner_(owner), core_(std::make_unique<Core>(owner)) {}
PortMapManager::~PortMapManager() = default;

void PortMapManager::SetSupport(const std::string& remote, bool supported) {
  if (remote.empty()) return;
  {
    std::lock_guard lock(core_->mu_);
    core_->known_[remote] = supported;
  }
  if (!supported) {
    {
      std::lock_guard lock(core_->mu_);
      core_->attached_.erase(remote);
    }
    core_->Post([this, remote] {
      core_->ClosePeer(remote);
      std::lock_guard lock(core_->mu_);
      core_->EnsurePeer(remote);
      for (const auto& rule : core_->rules_[remote])
        core_->live_[remote + "\n" + rule.id] = "unsupported";
    });
  }
}

bool PortMapManager::SupportKnown(const std::string& remote) const {
  std::lock_guard lock(core_->mu_);
  return core_->known_.count(remote) != 0;
}

bool PortMapManager::Supported(const std::string& remote) const {
  std::lock_guard lock(core_->mu_);
  const auto it = core_->known_.find(remote);
  return it != core_->known_.end() && it->second;
}

void PortMapManager::Attach(const std::string& remote) {
  if (remote.empty()) return;
  std::lock_guard lock(core_->mu_);
  core_->EnsurePeer(remote);
  if (core_->known_.count(remote) && !core_->known_[remote]) return;
  if (core_->attached_.insert(remote).second) core_->Publish(remote);
}

void PortMapManager::Detach(const std::string& remote) {
  {
    std::lock_guard lock(core_->mu_);
    core_->attached_.erase(remote);
    for (auto it = core_->live_.begin(); it != core_->live_.end();) {
      if (it->first.rfind(remote + "\n", 0) == 0) it = core_->live_.erase(it);
      else ++it;
    }
  }
  core_->Post([this, remote] { core_->ClosePeer(remote); });
}

void PortMapManager::ClosePeer(const std::string& remote) {
  Detach(remote);
}

void PortMapManager::CloseAll() {
  std::vector<std::string> peers;
  {
    std::lock_guard lock(core_->mu_);
    peers.assign(core_->attached_.begin(), core_->attached_.end());
    core_->attached_.clear();
    core_->live_.clear();
  }
  core_->Post([this] {
    std::vector<std::string> peers;
    for (const auto& [_, listener] : core_->listeners_) peers.push_back(listener.peer);
    for (const auto& [_, conn] : core_->conns_) peers.push_back(conn.peer);
    std::sort(peers.begin(), peers.end());
    peers.erase(std::unique(peers.begin(), peers.end()), peers.end());
    for (const auto& peer : peers) core_->ClosePeer(peer);
  });
  (void)peers;
}

bool PortMapManager::HandleControl(const char* data, size_t size, const std::string& remote) {
  if (!data || !size || size > 8000 || remote.empty()) return false;
  const std::string_view view(data, size);
  // Host information contains the key supports_port_map and an integer type.
  // value("type", "") throws on that number and aborts the process.
  if (view.find("\"port_map\"") == std::string_view::npos) return false;
  const auto message = Json::parse(view, nullptr, false);
  if (!message.is_object()) return false;
  const auto type = message.find("type");
  if (type == message.end() || !type->is_string() || *type != "port_map") return false;
  const auto op = message.value("op", "");
  const bool host = owner_.IsAuthorizedController(remote);
  if ((op == "probe" || op == "open" || op == "close") && !host) return true;
  core_->Post([this, remote, message] { core_->Handle(remote, message); });
  return true;
}

void PortMapManager::OnFrame(const std::string& remote, const char* data, size_t size) {
  if (!data || size < 5 || size > 5 + kChunk || remote.empty()) return;
  core_->Post([this, remote, bytes = std::vector<uint8_t>(data, data + size)] {
    core_->OnFrame(remote, bytes);
  });
}

std::vector<PortMapManager::Rule> PortMapManager::Rules(const std::string& remote) const {
  std::lock_guard lock(core_->mu_);
  core_->EnsurePeer(remote);
  auto rules = core_->rules_[remote];
  const bool unsupported = core_->known_.count(remote) && !core_->known_[remote];
  const bool attached = core_->attached_.count(remote) != 0;
  for (auto& rule : rules) {
    if (!rule.enabled) continue;
    if (unsupported) { rule.status = "unsupported"; rule.failed = true; continue; }
    if (!attached) continue;
    const auto it = core_->live_.find(remote + "\n" + rule.id);
    rule.status = it == core_->live_.end() ? "checking" : it->second;
    rule.ok = rule.status == "ok";
    rule.failed = rule.status == "fail" || rule.status == "busy" || rule.status == "unsupported";
  }
  return rules;
}

std::string PortMapManager::SaveRule(const std::string& remote, Rule rule) {
  rule.name = Trim(rule.name);
  rule.host = Trim(rule.host);
  if (rule.name.empty()) rule.name = "映射";
  if (rule.name.size() > 64 || !ValidHost(rule.host) || !ValidPort(rule.local_port) ||
      !ValidPort(rule.port) || remote.empty())
    return "invalid";
  std::lock_guard lock(core_->mu_);
  core_->EnsurePeer(remote);
  auto& rules = core_->rules_[remote];
  const auto same_port = std::find_if(rules.begin(), rules.end(), [&](const Rule& item) {
    return item.local_port == rule.local_port && item.id != rule.id;
  });
  if (same_port != rules.end()) return "duplicate";
    if (rule.id.empty()) {
    if (static_cast<int>(rules.size()) >= kMaxRules) return "full";
    rule.id = "r" + std::to_string(++core_->rule_seq_);
    rules.push_back(rule);
  } else {
    const auto it = std::find_if(rules.begin(), rules.end(), [&](const Rule& item) {
      return item.id == rule.id;
    });
    if (it == rules.end()) return "invalid";
    *it = rule;
  }
  core_->Persist(remote);
  core_->Publish(remote);
  return {};
}

void PortMapManager::RemoveRule(const std::string& remote, const std::string& id) {
  std::lock_guard lock(core_->mu_);
  core_->EnsurePeer(remote);
  auto& rules = core_->rules_[remote];
  std::erase_if(rules, [&](const Rule& rule) { return rule.id == id; });
  core_->live_.erase(remote + "\n" + id);
  core_->Persist(remote);
  core_->Publish(remote);
}

void PortMapManager::SetEnabled(const std::string& remote, const std::string& id, bool enabled) {
  std::lock_guard lock(core_->mu_);
  core_->EnsurePeer(remote);
  for (auto& rule : core_->rules_[remote]) if (rule.id == id) rule.enabled = enabled;
  if (!enabled) core_->live_.erase(remote + "\n" + id);
  core_->Persist(remote);
  core_->Publish(remote);
}

void PortMapManager::Retry(const std::string& remote, const std::string& id) {
  core_->Post([this, remote, id] {
    const auto key = remote + "\n" + id;
    if (const auto it = core_->listeners_.find(key); it != core_->listeners_.end()) {
      CloseSocket(it->second.sock);
      core_->listeners_.erase(it);
    }
  });
  std::lock_guard lock(core_->mu_);
  core_->live_[remote + "\n" + id] = "checking";
  core_->Publish(remote);
}
}  // namespace crossdesk
