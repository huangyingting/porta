import 'dart:io';

import 'package:flutter/services.dart';

import '../models/porta_models.dart';

/// Synchronizes Windows and Linux native system tray indicators with
/// [PortaController] state and forwards tray actions & scrubbed desktop deep
/// links back into Dart.
class DesktopTrayBridge {
  DesktopTrayBridge({
    required this.onToggleConnection,
    this.onDeepLink,
    this.onSelectProfile,
    this.onFastestExit,
    this.onSystemWake,
  });

  static const MethodChannel _channel = MethodChannel('dev.porta/desktop_tray');

  final Future<void> Function() onToggleConnection;
  final void Function(String uri)? onDeepLink;
  final Future<void> Function(String id)? onSelectProfile;
  final Future<void> Function()? onFastestExit;
  final Future<void> Function()? onSystemWake;
  bool _attached = false;

  bool get _supported {
    try {
      return Platform.isWindows || Platform.isLinux;
    } catch (_) {
      return false;
    }
  }

  void attach() {
    if (_attached || !_supported) return;
    _attached = true;
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'toggleConnection') {
        await onToggleConnection();
      } else if (call.method == 'deepLink') {
        final raw = call.arguments;
        if (raw is String && raw.trim().isNotEmpty) {
          onDeepLink?.call(raw.trim());
        }
      } else if (call.method == 'selectProfile') {
        final raw = call.arguments;
        if (raw is String && raw.trim().isNotEmpty) {
          await onSelectProfile?.call(raw.trim());
        }
      } else if (call.method == 'fastestExit') {
        await onFastestExit?.call();
      } else if (call.method == 'systemWake') {
        await onSystemWake?.call();
      }
      return null;
    });
  }

  Future<String?> consumeInitialLink() async {
    if (!_attached || !_supported) return null;
    try {
      final raw = await _channel.invokeMethod<String>('consumeInitialLink');
      if (raw != null && raw.trim().isNotEmpty) {
        return raw.trim();
      }
    } catch (_) {}
    return null;
  }

  void syncSnapshot(PortaSnapshot snapshot, {bool locked = false}) {
    if (!_attached || !_supported) return;
    if (locked) {
      _channel
          .invokeMethod<void>('updateTray', <String, dynamic>{
            'status': 'Locked (${snapshot.status})',
            'connected': snapshot.connected,
            'running': snapshot.running || snapshot.connected,
            'profile': '',
            'exit': '',
            'hasMultiGateway': false,
            'profiles': const <Map<String, dynamic>>[],
          })
          .catchError((_) {});
      return;
    }
    final profile = snapshot.activeProfile ?? snapshot.selectedProfile;
    final activeOrigin = snapshot.connectedServer.isNotEmpty
        ? snapshot.connectedServer
        : (profile?.serverUrl ?? '');
    final region = activeOrigin.isNotEmpty ? inferGatewayRegion(activeOrigin) : null;
    final host = activeOrigin
        .replaceFirst(RegExp(r'^https?://'), '')
        .replaceAll(RegExp(r'/$'), '');
    final exitSummary = host.isEmpty
        ? ''
        : (region != null ? '${region.code} · $host' : host);
    final profilesPayload = snapshot.profiles.take(16).map((p) {
      final pRegion =
          p.serverUrl.isNotEmpty ? inferGatewayRegion(p.serverUrl) : null;
      final displayName =
          pRegion != null ? '${pRegion.code} · ${p.name}' : p.name;
      return <String, dynamic>{
        'id': p.id,
        'name': displayName,
        'active': p.active || p.id == snapshot.activeProfileId,
        'selected': p.selected || p.id == snapshot.selectedProfileId,
      };
    }).toList(growable: false);
    _channel
        .invokeMethod<void>('updateTray', <String, dynamic>{
          'status': snapshot.status,
          'connected': snapshot.connected,
          'running': snapshot.running || snapshot.connected,
          'profile': profile?.name ?? '',
          'exit': exitSummary,
          'hasMultiGateway': (profile?.backupServers.isNotEmpty ?? false),
          'profiles': profilesPayload,
        })
        .catchError((_) {});
  }

  void showNotification(String title, String body) {
    if (!_attached || !_supported) return;
    _channel
        .invokeMethod<void>('notify', <String, dynamic>{
          'title': title,
          'body': body,
        })
        .catchError((_) {});
  }

  void dispose() {
    if (!_attached) return;
    _attached = false;
    _channel.setMethodCallHandler(null);
  }
}
