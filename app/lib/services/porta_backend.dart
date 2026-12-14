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
  Future<bool> canAuthenticateBiometrics() async => false;
  Future<bool> authenticateBiometric(String reason) async => false;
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
