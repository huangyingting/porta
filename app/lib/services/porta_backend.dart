import 'dart:async';
import 'dart:io';

import '../models/porta_models.dart';
import 'linux_backend.dart';
import 'method_channel_backend.dart';
import 'windows_backend.dart';

class PortaBackendException implements Exception {
  const PortaBackendException(this.message, {this.isServiceUnavailable = false});

  final String message;
  final bool isServiceUnavailable;

  @override
  String toString() => message;
}

abstract class PortaBackend {
  String get platformName;

  /// True when the native platform supports an integrated camera QR scanner.
  bool get supportsQrScan => false;

  /// True when the native platform supports connect-at-login scheduling.
  bool get supportsConnectAtLogin => false;

  /// True when the native platform supports per-app split tunneling (Android).
  bool get supportsPerAppSplitTunnel => false;

  /// True when the native platform supports Wi-Fi SSID On-Demand exclusions (iOS/macOS).
  bool get supportsTrustedWifiSsids => false;

  /// True when the native platform supports Apple strict `includeAllNetworks` leak guard toggles.
  bool get supportsStrictLeakGuard => false;

  /// True when the native platform supports Android battery-optimization whitelist prompts.
  bool get supportsBatteryOptimization => false;

  /// True when the native platform applies per-profile browser fingerprint selection.
  bool get supportsBrowserFingerprint =>
      platformName == 'linux' || platformName == 'windows';

  /// True when the native engine supports a local HTTP/SOCKS5 proxy listener.
  bool get supportsLocalProxy =>
      platformName == 'linux' || platformName == 'windows';

  Stream<PortaSnapshot> get snapshots;
  Stream<PortaTrafficSample> get traffic;

  /// Stream of incoming `porta://profile?...` URIs delivered by OS deep links.
  Stream<String> get incomingLinks => const Stream<String>.empty();

  /// Returns and clears any `porta://profile?...` URI that launched the app.
  Future<String?> consumeInitialLink() async => null;

  Future<void> initialize();
  Future<PortaSnapshot> fetchSnapshot();
  Future<PortaSnapshot> selectProfile(String id);
  Future<PortaSnapshot> saveProfile(ProfileDraft draft);
  Future<PortaSnapshot> deleteProfile(String id);
  Future<PortaSnapshot> connect(String id);
  Future<PortaSnapshot> disconnect();
  Future<PortaSnapshot> restoreNetwork();
  Future<PortaSnapshot> signInNetwork();
  Future<PortaSnapshot> clearActivity();
  Future<String> exportActivityLog(String content);
  Future<String?> scanQrCode() async => null;
  Future<List<InstalledAppInfo>> listInstalledApps() async =>
      const <InstalledAppInfo>[];
  Future<bool> isIgnoringBatteryOptimizations() async => true;
  Future<bool> requestIgnoreBatteryOptimizations() async => false;
  Future<bool> getSmartStandby() async => true;
  Future<bool> setSmartStandby(bool enabled) async => enabled;
  Future<bool> canAuthenticateBiometrics() async => false;
  Future<bool> authenticateBiometric(String reason) async => false;

  /// True when the native bridge provides platform-specific App Lock storage
  /// (iOS/macOS Application Support, Android `filesDir`).
  bool get usesNativeAppLockStorage => false;
  Future<String?> readAppLockConfig() async => null;
  Future<void> writeAppLockConfig(String content) async {}

  Future<String?> readUiPrefs() async => null;
  Future<void> writeUiPrefs(String content) async {}

  /// Syncs App Lock state to native menu bar / tray bridges (e.g. macOS).
  Future<void> setAppLocked(bool locked) async {}

  /// Validates that [raw] is a strict `http://` or `https://` URL with a
  /// non-empty host, no embedded credentials (`userInfo`), and no control chars.
  static Uri? parseSafeExternalHttpUri(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return null;
    for (final code in trimmed.codeUnits) {
      if (code < 0x20 || code == 0x7F) return null;
    }
    final uri = Uri.tryParse(trimmed);
    if (uri == null ||
        (uri.scheme != 'http' && uri.scheme != 'https') ||
        !uri.hasAuthority ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty) {
      return null;
    }
    return uri;
  }

  /// Launches a strictly validated `http://` or `https://` URL (e.g. a Wi-Fi
  /// captive-portal trigger page) in the system web browser.
  Future<bool> openExternalUrl(String url) async {
    final uri = parseSafeExternalHttpUri(url);
    if (uri == null) return false;
    try {
      if (Platform.isLinux) {
        await Process.start(
          'xdg-open',
          <String>[uri.toString()],
          mode: ProcessStartMode.detached,
        );
        return true;
      }
      if (Platform.isWindows) {
        final res = await Process.run(
          'rundll32',
          <String>['url.dll,FileProtocolHandler', uri.toString()],
        );
        return res.exitCode == 0;
      }
    } catch (_) {}
    return false;
  }

  /// Exports full stored profiles (including access tokens and manifest
  /// metadata) for passphrase-encrypted `.porta-backup` creation on in-sandbox
  /// platforms (Android, iOS, macOS). Privileged daemon/service backends return
  /// `null` and perform encryption inside the privileged process instead.
  Future<List<Map<String, dynamic>>?> exportBackupProfiles() async => null;

  /// Requests a privileged daemon/service to generate an already-encrypted
  /// `.porta-backup` envelope without exposing plaintext tokens over IPC.
  /// Returns `null` when unsupported by the backend.
  Future<String?> exportEncryptedBackup(String passphrase) async => null;

  /// Queries self-service portal account & devices inside a privileged
  /// daemon/service without exposing stored access tokens over local IPC.
  /// Returns `null` when the backend does not proxy portal calls.
  Future<Map<String, dynamic>?> fetchProfileAccount(String profileId) async =>
      null;

  /// Forgets an enrolled device via the privileged daemon/service without
  /// exposing stored access tokens over local IPC.
  /// Returns `null` when the backend does not proxy portal calls.
  Future<bool?> forgetProfileDevice(String profileId, String deviceId) async =>
      null;

  /// Requests a short-lived authenticated `/join#invite=<ticket>` download URL
  /// (`POST /v1/portal-ticket`) inside the privileged daemon/service without
  /// exposing plaintext access tokens over local IPC.
  /// Returns `null` when the backend does not proxy portal calls.
  Future<String?> requestPortalDownloadUrl(String profileId) async => null;

  /// Writes a `.porta-backup` file to user-accessible storage and returns its path.
  Future<String> exportBackupFile(String content) async {
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        Directory.systemTemp.path;
    final sep = Platform.pathSeparator;
    final dir = Directory('$home${sep}Downloads');
    final targetDir = dir.existsSync() ? dir : Directory.systemTemp;
    final stamp = DateTime.now().toUtc().millisecondsSinceEpoch;
    final file = File('${targetDir.path}${sep}porta-backup-$stamp.porta-backup');
    await file.writeAsString(content, flush: true);
    return file.path;
  }

  Future<PortaSnapshot?> connectAtLogin() async => null;

  void dispose();
}

PortaBackend createPlatformBackend() {
  if (Platform.isLinux) {
    return LinuxSocketBackend();
  }
  if (Platform.isWindows) {
    return WindowsFfiBackend();
  }
  return MethodChannelBackend();
}
