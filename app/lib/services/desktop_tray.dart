import 'dart:io';

import 'package:flutter/services.dart';

import '../models/porta_models.dart';

/// Synchronizes Windows and Linux native system tray indicators with
/// [PortaController] state and forwards tray toggle actions back into Dart.
class DesktopTrayBridge {
  DesktopTrayBridge({required this.onToggleConnection});

  static const MethodChannel _channel = MethodChannel('dev.porta/desktop_tray');

  final Future<void> Function() onToggleConnection;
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
      }
      return null;
    });
  }

  void syncSnapshot(PortaSnapshot snapshot) {
    if (!_attached || !_supported) return;
    final profile = snapshot.activeProfile ?? snapshot.selectedProfile;
    _channel
        .invokeMethod<void>('updateTray', <String, dynamic>{
          'status': snapshot.status,
          'connected': snapshot.connected,
          'running': snapshot.running || snapshot.connected,
          'profile': profile?.name ?? '',
        })
        .catchError((_) {});
  }

  void dispose() {
    if (!_attached) return;
    _attached = false;
    _channel.setMethodCallHandler(null);
  }
}
