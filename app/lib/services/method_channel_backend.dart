import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import '../models/porta_models.dart';
import 'porta_backend.dart';

/// Platform-channel bridge used on Android (`TunnelService`), iOS, and macOS
/// (`NEPacketTunnelProvider` + `PortaKit`).
class MethodChannelBackend extends PortaBackend {
  static const _methodChannel = MethodChannel('dev.porta/tunnel');
  static const _eventChannel = EventChannel('dev.porta/events');

  final _snapshotController = StreamController<PortaSnapshot>.broadcast();
  final _trafficController = StreamController<PortaTrafficSample>.broadcast();
  final _linkController = StreamController<String>.broadcast();
  StreamSubscription<dynamic>? _eventSub;
  bool _disposed = false;

  @override
  String get platformName {
    if (Platform.isAndroid) return 'android';
    if (Platform.isIOS) return 'ios';
    if (Platform.isMacOS) return 'macos';
    return 'mobile';
  }

  @override
  bool get supportsQrScan => Platform.isAndroid || Platform.isIOS;

  @override
  bool get supportsPerAppSplitTunnel => Platform.isAndroid;

  @override
  bool get supportsTrustedWifiSsids => Platform.isIOS || Platform.isMacOS;

  @override
  bool get supportsStrictLeakGuard => Platform.isIOS || Platform.isMacOS;

  @override
  bool get supportsBatteryOptimization => Platform.isAndroid;

  @override
  bool get supportsLocalProxy => Platform.isMacOS;

  @override
  bool get supportsConnectAtLogin => Platform.isMacOS || Platform.isIOS;

  @override
  Stream<PortaSnapshot> get snapshots => _snapshotController.stream;

  @override
  Stream<PortaTrafficSample> get traffic => _trafficController.stream;

  @override
  Stream<String> get incomingLinks => _linkController.stream;

  @override
  Future<String?> consumeInitialLink() async {
    try {
      final uri = await _methodChannel.invokeMethod<String>('consumeInitialLink');
      final trimmed = uri?.trim();
      return (trimmed != null && trimmed.isNotEmpty) ? trimmed : null;
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<void> initialize() async {
    _eventSub?.cancel();
    _eventSub = _eventChannel.receiveBroadcastStream().listen(
      (dynamic event) {
        if (_disposed || event == null) return;
        try {
          final Map<String, dynamic> map;
          if (event is String) {
            map = Map<String, dynamic>.from(jsonDecode(event) as Map);
          } else if (event is Map) {
            map = Map<String, dynamic>.from(event);
          } else {
            return;
          }
          final kind = map['event'];
          final payload = map['payload'];
          if (payload is Map) {
            final payloadMap = Map<String, dynamic>.from(payload);
            if (kind == 'snapshot') {
              _snapshotController.add(PortaSnapshot.fromJson(payloadMap));
            } else if (kind == 'traffic') {
              _trafficController.add(PortaTrafficSample.fromJson(payloadMap));
            } else if (kind == 'deepLink') {
              final uri = (payloadMap['uri'] ?? '').toString().trim();
              if (uri.isNotEmpty) {
                _linkController.add(uri);
              }
            }
          } else if (map.containsKey('profiles')) {
            _snapshotController.add(PortaSnapshot.fromJson(map));
          }
        } catch (_) {}
      },
      onError: (Object error) {
        if (_disposed) return;
        _snapshotController.addError(
          PortaBackendException(
            'Live tunnel status stream error: $error',
            isServiceUnavailable: true,
          ),
        );
      },
      onDone: () {
        if (_disposed) return;
        _snapshotController.addError(
          const PortaBackendException(
            'Live tunnel status updates stopped unexpectedly.',
            isServiceUnavailable: true,
          ),
        );
      },
    );
  }

  Future<PortaSnapshot> _invokeSnapshot(
    String method, [
    Map<String, dynamic>? args,
    bool publish = true,
  ]) async {
    try {
      final raw = await _methodChannel.invokeMethod<dynamic>(method, args);
      if (raw == null) {
        throw PortaBackendException('No response from $method.');
      }
      final Map<String, dynamic> map;
      if (raw is String) {
        map = Map<String, dynamic>.from(jsonDecode(raw) as Map);
      } else if (raw is Map) {
        map = Map<String, dynamic>.from(raw);
      } else {
        throw PortaBackendException('Unexpected response from $method.');
      }
      final snapRaw = map['snapshot'];
      final snapMap = snapRaw is Map ? Map<String, dynamic>.from(snapRaw) : map;
      final snap = PortaSnapshot.fromJson(snapMap);
      if (publish && !_disposed) {
        _snapshotController.add(snap);
      }
      return snap;
    } on PlatformException catch (e) {
      throw PortaBackendException(e.message ?? e.code);
    } on MissingPluginException {
      throw const PortaBackendException(
        'Native Porta VPN bridge is not registered on this platform.',
        isServiceUnavailable: true,
      );
    }
  }

  @override
  Future<PortaSnapshot> fetchSnapshot() => _invokeSnapshot('snapshot', null, false);

  @override
  Future<PortaSnapshot> selectProfile(String id) =>
      _invokeSnapshot('selectProfile', <String, dynamic>{'id': id});

  @override
  Future<PortaSnapshot> saveProfile(ProfileDraft draft) =>
      _invokeSnapshot('saveProfile', draft.toJson());

  @override
  Future<PortaSnapshot> deleteProfile(String id) =>
      _invokeSnapshot('deleteProfile', <String, dynamic>{'id': id});

  @override
  Future<PortaSnapshot> connect(String id) =>
      _invokeSnapshot('connect', <String, dynamic>{'id': id});

  @override
  Future<PortaSnapshot> disconnect() => _invokeSnapshot('disconnect');

  @override
  Future<PortaSnapshot> restoreNetwork() => _invokeSnapshot('restoreNetwork');

  @override
  Future<PortaSnapshot> signInNetwork() => _invokeSnapshot('signInNetwork');

  @override
  Future<PortaSnapshot> clearActivity() => _invokeSnapshot('clearActivity');

  @override
  Future<String> exportActivityLog(String content) async {
    try {
      final res = await _methodChannel.invokeMethod<String>(
        'exportActivityLog',
        <String, dynamic>{'content': content},
      );
      return res ?? '';
    } on PlatformException catch (e) {
      throw PortaBackendException(e.message ?? e.code);
    }
  }

  @override
  Future<String?> scanQrCode() async {
    if (!supportsQrScan) return null;
    try {
      return await _methodChannel.invokeMethod<String>('scanQrCode');
    } on PlatformException catch (e) {
      throw PortaBackendException(e.message ?? e.code);
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<List<InstalledAppInfo>> listInstalledApps() async {
    if (!supportsPerAppSplitTunnel) return const <InstalledAppInfo>[];
    try {
      final raw = await _methodChannel.invokeMethod<dynamic>('listInstalledApps');
      if (raw == null) return const <InstalledAppInfo>[];
      final List<dynamic> list;
      if (raw is String) {
        list = jsonDecode(raw) as List<dynamic>;
      } else if (raw is List) {
        list = raw;
      } else {
        return const <InstalledAppInfo>[];
      }
      return list
          .whereType<Map<dynamic, dynamic>>()
          .map((item) => InstalledAppInfo.fromJson(Map<String, dynamic>.from(item)))
          .where((item) => item.packageName.isNotEmpty)
          .toList(growable: false);
    } on PlatformException {
      return const <InstalledAppInfo>[];
    } on MissingPluginException {
      return const <InstalledAppInfo>[];
    }
  }

  @override
  Future<bool> isIgnoringBatteryOptimizations() async {
    if (!supportsBatteryOptimization) return true;
    try {
      return (await _methodChannel.invokeMethod<bool>(
            'isIgnoringBatteryOptimizations',
          )) ??
          true;
    } on PlatformException {
      return true;
    } on MissingPluginException {
      return true;
    }
  }

  @override
  Future<bool> requestIgnoreBatteryOptimizations() async {
    if (!supportsBatteryOptimization) return false;
    try {
      return (await _methodChannel.invokeMethod<bool>(
            'requestIgnoreBatteryOptimizations',
          )) ??
          false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  @override
  Future<bool> getSmartStandby() async {
    if (!supportsBatteryOptimization) return true;
    try {
      return (await _methodChannel.invokeMethod<bool>('getSmartStandby')) ??
          true;
    } catch (_) {
      return true;
    }
  }

  @override
  Future<bool> setSmartStandby(bool enabled) async {
    if (!supportsBatteryOptimization) return enabled;
    try {
      return (await _methodChannel.invokeMethod<bool>(
            'setSmartStandby',
            <String, dynamic>{'enabled': enabled},
          )) ??
          enabled;
    } catch (_) {
      return enabled;
    }
  }

  @override
  Future<bool> canAuthenticateBiometrics() async {
    try {
      return (await _methodChannel.invokeMethod<bool>(
            'canAuthenticateBiometrics',
          )) ??
          false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  @override
  Future<bool> authenticateBiometric(String reason) async {
    try {
      return (await _methodChannel.invokeMethod<bool>(
            'authenticateBiometric',
            <String, dynamic>{'reason': reason},
          )) ??
          false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  @override
  bool get usesNativeAppLockStorage =>
      Platform.isAndroid || Platform.isIOS || Platform.isMacOS;

  @override
  Future<String?> readAppLockConfig() async {
    return _methodChannel.invokeMethod<String>('readAppLockConfig');
  }

  @override
  Future<void> writeAppLockConfig(String content) async {
    final ok = await _methodChannel.invokeMethod<bool>(
      'writeAppLockConfig',
      <String, dynamic>{'content': content},
    );
    if (ok != true) {
      throw const PortaBackendException('Could not persist App Lock settings.');
    }
  }

  @override
  Future<String?> readUiPrefs() async {
    try {
      return await _methodChannel.invokeMethod<String>('readUiPrefs');
    } catch (_) {
      return null;
    }
  }

  @override
  Future<void> writeUiPrefs(String content) async {
    try {
      await _methodChannel.invokeMethod<bool>(
        'writeUiPrefs',
        <String, dynamic>{'content': content},
      );
    } catch (_) {}
  }

  @override
  Future<void> setAppLocked(bool locked) async {
    if (platformName != 'macos') return;
    try {
      await _methodChannel.invokeMethod<bool>(
        'setAppLocked',
        <String, dynamic>{'locked': locked},
      );
    } catch (_) {}
  }

  @override
  Future<bool> openExternalUrl(String url) async {
    final uri = PortaBackend.parseSafeExternalHttpUri(url);
    if (uri == null) return false;
    try {
      return (await _methodChannel.invokeMethod<bool>(
            'openExternalUrl',
            <String, dynamic>{'url': uri.toString()},
          )) ??
          false;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<List<Map<String, dynamic>>?> exportBackupProfiles() async {
    try {
      final raw = await _methodChannel.invokeMethod<String>('exportBackupProfiles');
      if (raw == null || raw.trim().isEmpty) return null;
      final decoded = jsonDecode(raw);
      if (decoded is! List) return null;
      return decoded
          .whereType<Map<dynamic, dynamic>>()
          .map((e) => Map<String, dynamic>.from(e))
          .toList(growable: false);
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<String> exportBackupFile(String content) async {
    try {
      final res = await _methodChannel.invokeMethod<String>(
        'exportBackupFile',
        <String, dynamic>{'content': content},
      );
      return res ?? '';
    } on PlatformException catch (e) {
      throw PortaBackendException(e.message ?? e.code);
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _eventSub?.cancel();
    _snapshotController.close();
    _trafficController.close();
    _linkController.close();
  }
}
