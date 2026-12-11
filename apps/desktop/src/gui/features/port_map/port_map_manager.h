#ifndef CROSSDESK_GUI_PORT_MAP_MANAGER_H_
#define CROSSDESK_GUI_PORT_MAP_MANAGER_H_

#include <memory>
#include <string>
#include <vector>

namespace crossdesk {

class GuiRuntime;

// Local TCP listeners forwarded across the existing remote session.
// shortcut: TCP only, 32KB frames; add UDP only if a real service needs it.
class PortMapManager {
 public:
  struct Rule {
    std::string id, name, host, status;
    int local_port = 0;
    int port = 0;
    bool enabled = false;
    bool ok = false;
    bool failed = false;
  };

  explicit PortMapManager(GuiRuntime& owner);
  ~PortMapManager();
  PortMapManager(const PortMapManager&) = delete;
  PortMapManager& operator=(const PortMapManager&) = delete;

  void SetSupport(const std::string& remote, bool supported);
  bool SupportKnown(const std::string& remote) const;
  bool Supported(const std::string& remote) const;
  void Attach(const std::string& remote);
  void Detach(const std::string& remote);
  void ClosePeer(const std::string& remote);
  void CloseAll();
  bool HandleControl(const char* data, size_t size, const std::string& remote);
  void OnFrame(const std::string& remote, const char* data, size_t size);
  std::vector<Rule> Rules(const std::string& remote) const;
  // Empty on success. Otherwise "invalid", "duplicate", or "full".
  std::string SaveRule(const std::string& remote, Rule rule);
  void RemoveRule(const std::string& remote, const std::string& id);
  void SetEnabled(const std::string& remote, const std::string& id, bool enabled);
  void Retry(const std::string& remote, const std::string& id);

 private:
  struct Core;
  GuiRuntime& owner_;
  std::unique_ptr<Core> core_;
};

}  // namespace crossdesk

#endif
