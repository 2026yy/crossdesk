#ifndef CROSSDESK_GUI_PORT_MAP_WINDOW_H_
#define CROSSDESK_GUI_PORT_MAP_WINDOW_H_

#include "crossdesk_ui.h"
#include "features/port_map/port_map_manager.h"

#include <memory>
#include <string>

namespace crossdesk {

class PortMapWindow {
 public:
  PortMapWindow(PortMapManager& maps, std::string remote, int language);
  ~PortMapWindow();
  void Show();
  void SetPeerName(const std::string& name);
  void UpdateLabels(int language);
  // False means the user closed the panel and the owner should drop it.
  bool Tick(bool connected);

 private:
  std::string Tr(const char* chinese, const char* english) const;
  std::string StatusText(const std::string& code) const;
  void Refresh(bool connected);
  PortMapManager& maps_;
  std::string remote_;
  bool chinese_ = true;
  bool closed_ = false;
  slint::ComponentHandle<ui::PortMapWindow> window_ = ui::PortMapWindow::create();
  std::shared_ptr<slint::VectorModel<ui::PortMapRule>> rules_ =
      std::make_shared<slint::VectorModel<ui::PortMapRule>>();
};

}  // namespace crossdesk

#endif
