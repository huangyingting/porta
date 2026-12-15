#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/encodable_value.h>
#include <flutter/flutter_view_controller.h>
#include <flutter/method_channel.h>
#include <shellapi.h>

#include <memory>
#include <string>
#include <vector>

#include "win32_window.h"

// A window that hosts the Flutter view and a native Windows system tray icon.
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|.
  explicit FlutterWindow(const flutter::DartProject& project);
  virtual ~FlutterWindow();

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  void InitSystemTray();
  void RemoveSystemTray();
  void ShowTrayContextMenu();
  void UpdateTrayTooltip(const std::string& status, bool running,
                         const std::string& profile);

  // The project to run.
  flutter::DartProject project_;

  // The Flutter instance hosted by this window.
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;

  // Platform channel synchronizing tray tooltip/actions with Flutter.
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> tray_channel_;

  struct TrayProfileItem {
    std::string id;
    std::wstring label;
    bool active = false;
    bool selected = false;
  };

  NOTIFYICONDATAW tray_icon_{};
  UINT taskbar_created_msg_ = 0;
  bool tray_icon_added_ = false;
  bool tray_running_ = false;
  bool tray_connected_ = false;
  bool tray_has_multi_gateway_ = false;
  bool tray_dart_ready_ = false;
  std::string pending_deep_link_;
  std::wstring tray_status_ = L"Disconnected";
  std::wstring tray_exit_;
  std::wstring tray_tip_ = L"Porta — Disconnected";
  std::vector<TrayProfileItem> tray_profiles_;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_
