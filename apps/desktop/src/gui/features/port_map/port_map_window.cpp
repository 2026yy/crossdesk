#include "features/port_map/port_map_window.h"

#include <algorithm>
#include <charconv>
#include <string>

extern unsigned char fa_solid_900_ttf[];
extern unsigned int fa_solid_900_ttf_len;

#include "ui/model_update.h"

namespace crossdesk {
namespace {
slint::SharedString S(std::string_view value) { return slint::SharedString(value); }

int ParsePort(std::string_view text) {
  int port = 0;
  const auto parsed = std::from_chars(text.data(), text.data() + text.size(), port);
  if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) return 0;
  return port;
}
}  // namespace

std::string PortMapWindow::Tr(const char* chinese, const char* english) const {
  return chinese_ ? chinese : english;
}

std::string PortMapWindow::StatusText(const std::string& code) const {
  if (code == "ok") return Tr("映射成功", "Mapped");
  if (code == "fail") return Tr("映射失败", "Failed");
  if (code == "busy") return Tr("本地端口被占用", "Local port is in use");
  if (code == "checking") return Tr("检测中", "Checking");
  if (code == "unsupported") return Tr("对方版本不支持", "Peer version unsupported");
  return {};
}

PortMapWindow::PortMapWindow(PortMapManager& maps, std::string remote, int language)
    : maps_(maps), remote_(std::move(remote)), chinese_(language == 0 || language == 3) {
  window_->window().window_handle().register_font_from_data(fa_solid_900_ttf, fa_solid_900_ttf_len);
  window_->window().set_size(slint::LogicalSize({680, 480}));
  window_->set_chinese(chinese_);
  window_->set_rules(rules_);
  window_->on_add([this] {
    window_->set_editing(true);
    window_->set_edit_id("");
    window_->set_edit_name("");
    window_->set_edit_local("");
    window_->set_edit_host("127.0.0.1");
    window_->set_edit_port("");
    window_->set_edit_enabled(true);
    window_->set_notice("");
  });
  window_->on_cancel_edit([this] { window_->set_editing(false); window_->set_notice(""); });
  window_->on_save([this] {
    PortMapManager::Rule rule;
    rule.id = std::string(window_->get_edit_id());
    rule.name = std::string(window_->get_edit_name());
    rule.host = std::string(window_->get_edit_host());
    rule.local_port = ParsePort(std::string(window_->get_edit_local()));
    rule.port = ParsePort(std::string(window_->get_edit_port()));
    rule.enabled = window_->get_edit_enabled();
    const auto error = maps_.SaveRule(remote_, rule);
    if (error == "duplicate")
      window_->set_notice(S(Tr("本地端口不能重复", "Local port is already used")));
    else if (error == "full")
      window_->set_notice(S(Tr("规则已达上限", "Too many mappings")));
    else if (!error.empty())
      window_->set_notice(S(Tr("请检查地址和端口", "Check the address and ports")));
    else {
      window_->set_notice("");
      window_->set_editing(false);
    }
  });
  window_->on_toggle([this](slint::SharedString id, bool enabled) {
    maps_.SetEnabled(remote_, std::string(id), enabled);
  });
  window_->on_edit([this](slint::SharedString id) {
    const auto rules = maps_.Rules(remote_);
    const auto it = std::find_if(rules.begin(), rules.end(), [&](const auto& rule) {
      return rule.id == std::string(id);
    });
    if (it == rules.end()) return;
    window_->set_editing(true);
    window_->set_edit_id(S(it->id));
    window_->set_edit_name(S(it->name));
    window_->set_edit_local(S(std::to_string(it->local_port)));
    window_->set_edit_host(S(it->host));
    window_->set_edit_port(S(std::to_string(it->port)));
    window_->set_edit_enabled(it->enabled);
    window_->set_notice("");
  });
  window_->on_remove([this](slint::SharedString id) {
    maps_.RemoveRule(remote_, std::string(id));
  });
  window_->on_retry([this](slint::SharedString id) { maps_.Retry(remote_, std::string(id)); });
  window_->window().on_close_requested([this] {
    maps_.Detach(remote_);
    closed_ = true;
    window_->hide();
    return slint::CloseRequestResponse::HideWindow;
  });
}

PortMapWindow::~PortMapWindow() { maps_.Detach(remote_); }

void PortMapWindow::Show() {
  closed_ = false;
  maps_.Attach(remote_);
  window_->show();
}

void PortMapWindow::SetPeerName(const std::string& name) {
  const auto text = S(name.empty() ? Tr("远端设备", "Remote device") : name);
  if (window_->get_peer_name() != text) window_->set_peer_name(text);
}

void PortMapWindow::UpdateLabels(int language) {
  chinese_ = language == 0 || language == 3;
  window_->set_chinese(chinese_);
}

bool PortMapWindow::Tick(bool connected) {
  if (closed_) return false;
  if (connected && window_->window().is_visible()) maps_.Attach(remote_);
  Refresh(connected);
  return true;
}

void PortMapWindow::Refresh(bool connected) {
  const bool known = maps_.SupportKnown(remote_);
  const bool supported = !known || maps_.Supported(remote_);
  std::string link;
  if (!connected) link = Tr("未连接", "Not connected");
  else if (!supported) link = Tr("对方版本不支持端口映射", "This peer does not support port mapping");
  else link = Tr("已连接", "Connected");
  window_->set_link_text(S(link));
  window_->set_link_ok(connected && supported);
  std::vector<ui::PortMapRule> rows;
  for (const auto& rule : maps_.Rules(remote_)) {
    ui::PortMapRule row;
    row.id = S(rule.id);
    row.name = S(rule.name);
    row.local_port = S(std::to_string(rule.local_port));
    row.target = S(rule.host + ":" + std::to_string(rule.port));
    row.enabled = rule.enabled;
    row.status = S(StatusText(rule.status));
    row.ok = rule.ok;
    row.failed = rule.failed;
    rows.push_back(std::move(row));
  }
  ui::UpdateModelRows(*rules_, std::move(rows));
}
}  // namespace crossdesk
