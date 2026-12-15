#include "flutter_window.h"

#include <flutter/standard_method_codec.h>

#include <optional>
#include <string>

#include "flutter/generated_plugin_registrant.h"
#include "resource.h"
#include "utils.h"

namespace {
constexpr UINT kTrayCallbackMessage = WM_APP + 101;
constexpr UINT kTrayIconId = 1;
constexpr UINT_PTR kMenuShowId = 2001;
constexpr UINT_PTR kMenuToggleId = 2002;
constexpr UINT_PTR kMenuHideId = 2003;
constexpr UINT_PTR kMenuQuitId = 2004;
constexpr UINT_PTR kMenuFastestExitId = 2005;
constexpr UINT_PTR kMenuProfileBaseId = 2100;
constexpr ULONG_PTR kDeepLinkCopyDataId = 0x504F5254;  // "PORT"

bool StartsWithPortaScheme(const std::string& uri) {
  if (uri.size() < 8) {
    return false;
  }
  return _strnicmp(uri.c_str(), "porta://", 8) == 0;
}

std::wstring Utf8ToWide(const std::string& value) {
  if (value.empty()) {
    return L"";
  }
  int len = MultiByteToWideChar(CP_UTF8, 0, value.c_str(),
                                static_cast<int>(value.size()), nullptr, 0);
  if (len <= 0) {
    return L"";
  }
  std::wstring wide(static_cast<size_t>(len), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, value.c_str(),
                      static_cast<int>(value.size()), wide.data(), len);
  return wide;
}

void RegisterPortaUrlProtocol() {
  wchar_t exe_path[MAX_PATH] = {};
  DWORD path_len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
  if (path_len == 0 || path_len >= MAX_PATH) {
    return;
  }
  HKEY base_key = nullptr;
  if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\porta", 0,
                      nullptr, 0, KEY_WRITE, nullptr, &base_key,
                      nullptr) != ERROR_SUCCESS) {
    return;
  }
  const wchar_t* desc = L"URL:Porta Profile";
  RegSetValueExW(base_key, nullptr, 0, REG_SZ,
                 reinterpret_cast<const BYTE*>(desc),
                 static_cast<DWORD>((wcslen(desc) + 1) * sizeof(wchar_t)));
  const wchar_t* empty = L"";
  RegSetValueExW(base_key, L"URL Protocol", 0, REG_SZ,
                 reinterpret_cast<const BYTE*>(empty), sizeof(wchar_t));

  HKEY cmd_key = nullptr;
  if (RegCreateKeyExW(base_key, L"shell\\open\\command", 0, nullptr, 0,
                      KEY_WRITE, nullptr, &cmd_key, nullptr) == ERROR_SUCCESS) {
    std::wstring command = L"\"";
    command += exe_path;
    command += L"\" \"%1\"";
    RegSetValueExW(
        cmd_key, nullptr, 0, REG_SZ,
        reinterpret_cast<const BYTE*>(command.c_str()),
        static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(cmd_key);
  }
  RegCloseKey(base_key);
}
}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() { RemoveSystemTray(); }

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  tray_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(), "dev.porta/desktop_tray",
          &flutter::StandardMethodCodec::GetInstance());
  tray_channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) {
        if (call.method_name() == "consumeInitialLink") {
          tray_dart_ready_ = true;
          if (!pending_deep_link_.empty()) {
            std::string link = pending_deep_link_;
            SecureZeroMemory(pending_deep_link_.data(),
                             pending_deep_link_.size());
            pending_deep_link_.clear();
            result->Success(flutter::EncodableValue(link));
            return;
          }
          result->Success();
          return;
        }
        if (call.method_name() == "updateTray") {
          tray_dart_ready_ = true;
          std::string status = "Disconnected";
          std::string profile;
          std::string exit_summary;
          bool running = false;
          bool connected = false;
          bool has_multi = false;
          std::vector<TrayProfileItem> next_profiles;
          if (const auto* args =
                  std::get_if<flutter::EncodableMap>(call.arguments())) {
            if (auto it = args->find(flutter::EncodableValue("status"));
                it != args->end()) {
              if (const auto* s = std::get_if<std::string>(&it->second)) {
                status = *s;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("profile"));
                it != args->end()) {
              if (const auto* s = std::get_if<std::string>(&it->second)) {
                profile = *s;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("exit"));
                it != args->end()) {
              if (const auto* s = std::get_if<std::string>(&it->second)) {
                exit_summary = *s;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("running"));
                it != args->end()) {
              if (const auto* b = std::get_if<bool>(&it->second)) {
                running = *b;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("connected"));
                it != args->end()) {
              if (const auto* b = std::get_if<bool>(&it->second)) {
                connected = *b;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("hasMultiGateway"));
                it != args->end()) {
              if (const auto* b = std::get_if<bool>(&it->second)) {
                has_multi = *b;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("profiles"));
                it != args->end()) {
              if (const auto* list =
                      std::get_if<flutter::EncodableList>(&it->second)) {
                for (const auto& raw_item : *list) {
                  if (next_profiles.size() >= 16) break;
                  const auto* item =
                      std::get_if<flutter::EncodableMap>(&raw_item);
                  if (!item) continue;
                  TrayProfileItem entry;
                  if (auto id_it = item->find(flutter::EncodableValue("id"));
                      id_it != item->end()) {
                    if (const auto* s =
                            std::get_if<std::string>(&id_it->second)) {
                      entry.id = *s;
                    }
                  }
                  if (auto n_it = item->find(flutter::EncodableValue("name"));
                      n_it != item->end()) {
                    if (const auto* s =
                            std::get_if<std::string>(&n_it->second)) {
                      entry.label = Utf8ToWide(*s);
                    }
                  }
                  if (auto a_it = item->find(flutter::EncodableValue("active"));
                      a_it != item->end()) {
                    if (const auto* b = std::get_if<bool>(&a_it->second)) {
                      entry.active = *b;
                    }
                  }
                  if (auto s_it =
                          item->find(flutter::EncodableValue("selected"));
                      s_it != item->end()) {
                    if (const auto* b = std::get_if<bool>(&s_it->second)) {
                      entry.selected = *b;
                    }
                  }
                  if (!entry.id.empty() && !entry.label.empty()) {
                    next_profiles.push_back(std::move(entry));
                  }
                }
              }
            }
          }
          tray_connected_ = connected;
          tray_has_multi_gateway_ = has_multi;
          tray_exit_ = Utf8ToWide(exit_summary);
          tray_profiles_ = std::move(next_profiles);
          UpdateTrayTooltip(status, running, profile);
          result->Success();
          return;
        }
        if (call.method_name() == "notify") {
          std::string title = "Porta";
          std::string body;
          if (const auto* args =
                  std::get_if<flutter::EncodableMap>(call.arguments())) {
            if (auto it = args->find(flutter::EncodableValue("title"));
                it != args->end()) {
              if (const auto* s = std::get_if<std::string>(&it->second)) {
                title = *s;
              }
            }
            if (auto it = args->find(flutter::EncodableValue("body"));
                it != args->end()) {
              if (const auto* s = std::get_if<std::string>(&it->second)) {
                body = *s;
              }
            }
          }
          if (tray_icon_added_ && !body.empty()) {
            NOTIFYICONDATAW toast = tray_icon_;
            toast.uFlags |= NIF_INFO;
            toast.dwInfoFlags = NIIF_INFO;
            wcsncpy_s(toast.szInfoTitle, Utf8ToWide(title).c_str(), _TRUNCATE);
            wcsncpy_s(toast.szInfo, Utf8ToWide(body).c_str(), _TRUNCATE);
            Shell_NotifyIconW(NIM_MODIFY, &toast);
          }
          result->Success();
          return;
        }
        result->NotImplemented();
      });

  taskbar_created_msg_ = RegisterWindowMessageW(L"TaskbarCreated");
  if (GetHandle()) {
    // porta.exe runs elevated (requireAdministrator) while explorer.exe runs
    // at Medium integrity; allow both TaskbarCreated and the tray callback
    // message across UIPI so tray clicks and Explorer restarts always work.
    if (taskbar_created_msg_ != 0) {
      ChangeWindowMessageFilterEx(GetHandle(), taskbar_created_msg_,
                                  MSGFLT_ALLOW, nullptr);
    }
    ChangeWindowMessageFilterEx(GetHandle(), kTrayCallbackMessage, MSGFLT_ALLOW,
                                nullptr);
  }
  InitSystemTray();
  RegisterPortaUrlProtocol();

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (!pending_deep_link_.empty()) {
    SecureZeroMemory(pending_deep_link_.data(), pending_deep_link_.size());
    pending_deep_link_.clear();
  }
  tray_dart_ready_ = false;
  RemoveSystemTray();
  tray_channel_.reset();
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

void FlutterWindow::InitSystemTray() {
  if (tray_icon_added_ || !GetHandle()) {
    return;
  }
  ZeroMemory(&tray_icon_, sizeof(tray_icon_));
  tray_icon_.cbSize = sizeof(NOTIFYICONDATAW);
  tray_icon_.hWnd = GetHandle();
  tray_icon_.uID = kTrayIconId;
  tray_icon_.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  tray_icon_.uCallbackMessage = kTrayCallbackMessage;
  tray_icon_.hIcon =
      LoadIcon(GetModuleHandle(nullptr), MAKEINTRESOURCE(IDI_APP_ICON));
  wcsncpy_s(tray_icon_.szTip, tray_tip_.c_str(), _TRUNCATE);
  tray_icon_added_ = Shell_NotifyIconW(NIM_ADD, &tray_icon_) == TRUE ||
                     Shell_NotifyIconW(NIM_MODIFY, &tray_icon_) == TRUE;
}

void FlutterWindow::RemoveSystemTray() {
  if (!tray_icon_added_) {
    return;
  }
  Shell_NotifyIconW(NIM_DELETE, &tray_icon_);
  tray_icon_added_ = false;
}

void FlutterWindow::UpdateTrayTooltip(const std::string& status, bool running,
                                      const std::string& profile) {
  tray_running_ = running;
  std::wstring wide_status = Utf8ToWide(status);
  if (wide_status.empty()) {
    wide_status = L"Disconnected";
  }
  tray_status_ = wide_status;
  tray_tip_ = L"Porta — " + wide_status;
  if (!profile.empty()) {
    tray_tip_ += L" (" + Utf8ToWide(profile) + L")";
  }
  if (tray_icon_added_) {
    wcsncpy_s(tray_icon_.szTip, tray_tip_.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &tray_icon_);
  }
}

void FlutterWindow::ShowTrayContextMenu() {
  HMENU menu = CreatePopupMenu();
  if (!menu) {
    return;
  }
  const auto profiles_snapshot = tray_profiles_;
  std::wstring header = L"Porta · " + tray_status_;
  AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, header.c_str());
  if (tray_connected_ && !tray_exit_.empty()) {
    std::wstring exit_line = L"Exit: " + tray_exit_;
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, exit_line.c_str());
  }
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu, MF_STRING, kMenuToggleId,
              tray_running_ ? L"Disconnect" : L"Connect");
  if (tray_has_multi_gateway_) {
    AppendMenuW(menu, MF_STRING, kMenuFastestExitId, L"Switch to Fastest Exit");
  }
  if (!profiles_snapshot.empty()) {
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    for (size_t i = 0; i < profiles_snapshot.size(); ++i) {
      UINT flags = MF_STRING;
      if (profiles_snapshot[i].active || profiles_snapshot[i].selected) {
        flags |= MF_CHECKED;
      }
      AppendMenuW(menu, flags, kMenuProfileBaseId + i,
                  profiles_snapshot[i].label.c_str());
    }
  }
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu, MF_STRING, kMenuShowId, L"Show Porta");
  AppendMenuW(menu, MF_STRING, kMenuHideId, L"Hide to Tray");
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu, MF_STRING, kMenuQuitId, L"Quit Porta");

  POINT cursor{};
  GetCursorPos(&cursor);
  SetForegroundWindow(GetHandle());
  // Use TPM_RETURNCMD | TPM_NONOTIFY and dispatch against the local
  // profiles_snapshot so concurrent updateTray() calls never shift indices.
  const UINT selected = static_cast<UINT>(TrackPopupMenu(
      menu,
      TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RETURNCMD |
          TPM_NONOTIFY,
      cursor.x, cursor.y, 0, GetHandle(), nullptr));
  PostMessage(GetHandle(), WM_NULL, 0, 0);
  DestroyMenu(menu);

  if (selected >= kMenuProfileBaseId &&
      selected < kMenuProfileBaseId + profiles_snapshot.size()) {
    const size_t idx = static_cast<size_t>(selected - kMenuProfileBaseId);
    if (tray_channel_) {
      tray_channel_->InvokeMethod(
          "selectProfile",
          std::make_unique<flutter::EncodableValue>(profiles_snapshot[idx].id));
    }
    return;
  }
  switch (selected) {
    case kMenuShowId:
      ShowWindow(GetHandle(), SW_SHOW);
      ShowWindow(GetHandle(), SW_RESTORE);
      SetForegroundWindow(GetHandle());
      break;
    case kMenuHideId:
      ShowWindow(GetHandle(), SW_HIDE);
      break;
    case kMenuToggleId:
      if (tray_channel_) {
        tray_channel_->InvokeMethod("toggleConnection", nullptr);
      }
      break;
    case kMenuFastestExitId:
      if (tray_channel_) {
        tray_channel_->InvokeMethod("fastestExit", nullptr);
      }
      break;
    case kMenuQuitId:
      PostMessage(GetHandle(), WM_CLOSE, 0, 0);
      break;
    default:
      break;
  }
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  if (taskbar_created_msg_ != 0 && message == taskbar_created_msg_) {
    tray_icon_added_ = false;
    InitSystemTray();
    return 0;
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
    case WM_COPYDATA: {
      const auto* cds = reinterpret_cast<const COPYDATASTRUCT*>(lparam);
      if (cds != nullptr && cds->dwData == kDeepLinkCopyDataId &&
          cds->lpData != nullptr && cds->cbData > 0 && cds->cbData <= 16384) {
        std::string uri(static_cast<const char*>(cds->lpData), cds->cbData);
        if (StartsWithPortaScheme(uri)) {
          ShowWindow(hwnd, SW_SHOW);
          ShowWindow(hwnd, SW_RESTORE);
          SetForegroundWindow(hwnd);
          if (tray_channel_ && tray_dart_ready_) {
            tray_channel_->InvokeMethod(
                "deepLink", std::make_unique<flutter::EncodableValue>(uri));
          } else {
            if (!pending_deep_link_.empty()) {
              SecureZeroMemory(pending_deep_link_.data(),
                               pending_deep_link_.size());
            }
            pending_deep_link_ = std::move(uri);
          }
          return TRUE;
        }
      }
      break;
    }
    case kTrayCallbackMessage:
      if (lparam == WM_LBUTTONUP || lparam == WM_LBUTTONDBLCLK) {
        ShowWindow(hwnd, SW_SHOW);
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
      } else if (lparam == WM_RBUTTONUP || lparam == WM_CONTEXTMENU) {
        ShowTrayContextMenu();
      }
      return 0;
    case WM_POWERBROADCAST:
      if (wparam == PBT_APMRESUMEAUTOMATIC || wparam == PBT_APMRESUMESUSPEND) {
        if (tray_channel_ && tray_dart_ready_) {
          tray_channel_->InvokeMethod("systemWake", nullptr);
        }
      }
      break;
    case WM_COMMAND: {
      const UINT_PTR cmd = LOWORD(wparam);
      if (cmd >= kMenuProfileBaseId &&
          cmd < kMenuProfileBaseId + tray_profiles_.size()) {
        const size_t idx = static_cast<size_t>(cmd - kMenuProfileBaseId);
        if (tray_channel_) {
          tray_channel_->InvokeMethod(
              "selectProfile",
              std::make_unique<flutter::EncodableValue>(tray_profiles_[idx].id));
        }
        return 0;
      }
      switch (cmd) {
        case kMenuShowId:
          ShowWindow(hwnd, SW_SHOW);
          ShowWindow(hwnd, SW_RESTORE);
          SetForegroundWindow(hwnd);
          return 0;
        case kMenuHideId:
          ShowWindow(hwnd, SW_HIDE);
          return 0;
        case kMenuToggleId:
          if (tray_channel_) {
            tray_channel_->InvokeMethod("toggleConnection", nullptr);
          }
          return 0;
        case kMenuFastestExitId:
          if (tray_channel_) {
            tray_channel_->InvokeMethod("fastestExit", nullptr);
          }
          return 0;
        case kMenuQuitId:
          // Use WM_CLOSE so Flutter invokes didRequestAppExit() and disposes
          // the active VPN controller cleanly before process exit.
          PostMessage(hwnd, WM_CLOSE, 0, 0);
          return 0;
      }
      break;
    }
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
