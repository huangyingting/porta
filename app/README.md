# Porta App (Unified Flutter Client)

Unified cross-platform Flutter UI for Porta across **Linux, Windows, Android, iOS, and macOS**, wired to each platform's native Rust/OS tunnel engine:

- **Linux**: `dart:io` Unix socket bridge to `porta-client --daemon` (`app/lib/services/linux_backend.dart`).
- **Windows**: `dart:ffi` bridge to `porta_windows.dll` (`rust/porta-windows`, `app/lib/services/windows_backend.dart`).
- **Android**: `MethodChannel`/`EventChannel` bridge to `MainActivity` + `TunnelService` + `libporta_android.so` (`app/android/`).
- **iOS & macOS**: `MethodChannel`/`EventChannel` bridge to `NETunnelProviderManager` + Keychain + `PortaKit` (`app/ios/`, `app/macos/`, `apple/`).

## Development

```sh
make test-flutter         # flutter pub get, analyze, and widget/unit tests
make build-linux-desktop  # builds bin/porta-desktop release bundle
make android-debug        # builds and tests Android APK + Rust JNI libs
make build-apple-apps     # builds iOS and macOS apps on macOS with Xcode
```
