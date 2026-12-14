#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <shellapi.h>
#include <windows.h>

#include "flutter_window.h"
#include "utils.h"

namespace {
bool IsProcessElevated() {
  HANDLE token = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return false;
  }
  TOKEN_ELEVATION elevation{};
  DWORD size = 0;
  bool elevated =
      ::GetTokenInformation(token, TokenElevation, &elevation,
                            sizeof(elevation), &size) != 0 &&
      elevation.TokenIsElevated != 0;
  ::CloseHandle(token);
  return elevated;
}

bool IsPortaWindowsServiceRunning() {
  return ::WaitNamedPipeW(L"\\\\.\\pipe\\porta-client-control", 100) != 0 ||
         ::GetLastError() == ERROR_SEM_TIMEOUT;
}
}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  for (const auto& arg : command_line_arguments) {
    if (arg.size() >= 8 && _strnicmp(arg.c_str(), "porta://", 8) == 0 &&
        arg.size() <= 16384) {
      HWND existing = ::FindWindowW(L"FLUTTER_RUNNER_WIN32_WINDOW", L"Porta");
      if (existing != nullptr) {
        COPYDATASTRUCT cds{};
        cds.dwData = 0x504F5254;  // "PORT"
        cds.cbData = static_cast<DWORD>(arg.size());
        cds.lpData = const_cast<char*>(arg.data());
        ::SendMessageW(existing, WM_COPYDATA, 0,
                       reinterpret_cast<LPARAM>(&cds));
        ::ShowWindow(existing, SW_SHOW);
        ::ShowWindow(existing, SW_RESTORE);
        ::SetForegroundWindow(existing);
        ::CoUninitialize();
        return EXIT_SUCCESS;
      }
      break;
    }
  }

  // When the PortaClient Windows Service is running, stay unprivileged (no UAC
  // prompt) and attach to \\.\pipe\porta-client-control. Otherwise, for
  // portable ZIP runs without the service installed, self-elevate so Wintun
  // and WFP filters can be managed in-process.
  if (!IsPortaWindowsServiceRunning() && !IsProcessElevated()) {
    wchar_t exe_path[MAX_PATH] = {};
    DWORD len = ::GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
      HINSTANCE res = ::ShellExecuteW(nullptr, L"runas", exe_path, command_line,
                                      nullptr, show_command);
      if (reinterpret_cast<INT_PTR>(res) > 32) {
        ::CoUninitialize();
        return EXIT_SUCCESS;
      }
    }
  }

  flutter::DartProject project(L"data");

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(500, 780);
  if (!window.Create(L"Porta", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  return EXIT_SUCCESS;
}
