import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../models/porta_models.dart';
import 'porta_backend.dart';

const String _defaultControlSocket = '/run/porta-client/control.sock';

/// Communicates directly with `porta-client --daemon` over its Unix domain socket
/// using the existing one-JSON-line request/response protocol.
class LinuxSocketBackend extends PortaBackend {
  LinuxSocketBackend({String? socketPath})
      : _socketPath = socketPath ??
            Platform.environment['PORTA_CONTROL_SOCKET'] ??
            _defaultControlSocket;

  final String _socketPath;
  final _snapshotController = StreamController<PortaSnapshot>.broadcast();
  final _trafficController = StreamController<PortaTrafficSample>.broadcast();
  Timer? _pollTimer;
  bool _disposed = false;
  bool _pollInFlight = false;
  int _consecutivePollFailures = 0;
  String _lastStatusSignature = '';

  @override
  String get platformName => 'linux';

  @override
  bool get supportsConnectAtLogin => true;

  @override
  Stream<PortaSnapshot> get snapshots => _snapshotController.stream;

  @override
  Stream<PortaTrafficSample> get traffic => _trafficController.stream;

  @override
  Future<void> initialize() async {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      _pollOnce();
    });
  }

  Future<void> _pollOnce() async {
    if (_disposed || _pollInFlight) return;
    _pollInFlight = true;
    try {
      final snap = await _request(<String, dynamic>{'command': 'snapshot'});
      if (!_disposed) {
        final sig =
            '${snap.status}|${snap.detail}|${snap.activeProfileId}|${snap.connected}';
        if (_consecutivePollFailures > 0 || sig != _lastStatusSignature) {
          _lastStatusSignature = sig;
          _snapshotController.add(snap);
        }
        _consecutivePollFailures = 0;
        if (snap.connected || snap.uploadRate > 0 || snap.downloadRate > 0) {
          _trafficController.add(
            PortaTrafficSample(
              timestamp: DateTime.now(),
              bytesUploaded: snap.bytesUploaded,
              bytesDownloaded: snap.bytesDownloaded,
              uploadRate: snap.uploadRate,
              downloadRate: snap.downloadRate,
            ),
          );
        }
      }
    } catch (error) {
      _consecutivePollFailures += 1;
      if (!_disposed && _consecutivePollFailures == 3) {
        _snapshotController.addError(
          error is PortaBackendException
              ? error
              : PortaBackendException(
                  error.toString(),
                  isServiceUnavailable: true,
                ),
        );
      }
    } finally {
      _pollInFlight = false;
    }
  }

  Future<Map<String, dynamic>> _requestRaw(Map<String, dynamic> payload) async {
    Socket? socket;
    try {
      final address = InternetAddress(_socketPath, type: InternetAddressType.unix);
      socket = await Socket.connect(
        address,
        0,
        timeout: const Duration(seconds: 5),
      );
      socket.add(utf8.encode('${jsonEncode(payload)}\n'));
      await socket.flush();

      final rawLine = await utf8.decoder
          .bind(socket)
          .transform(const LineSplitter())
          .first
          .timeout(const Duration(seconds: 15));

      final decoded = jsonDecode(rawLine);
      if (decoded is! Map<String, dynamic>) {
        throw const PortaBackendException('Malformed daemon response.');
      }
      final err = decoded['error'];
      if (err is String && err.isNotEmpty) {
        throw PortaBackendException(err);
      }
      return decoded;
    } on SocketException catch (e) {
      throw PortaBackendException(
        'Cannot reach Porta service ($_socketPath): ${e.message}',
        isServiceUnavailable: true,
      );
    } on TimeoutException {
      throw const PortaBackendException(
        'Timed out waiting for Porta service.',
        isServiceUnavailable: true,
      );
    } on StateError {
      throw const PortaBackendException(
        'Porta service closed the connection unexpectedly.',
        isServiceUnavailable: true,
      );
    } finally {
      try {
        socket?.destroy();
      } catch (_) {}
    }
  }

  Future<PortaSnapshot> _request(
    Map<String, dynamic> payload, {
    bool publish = true,
  }) async {
    final decoded = await _requestRaw(payload);
    final snapRaw = decoded['snapshot'];
    if (snapRaw is! Map) {
      throw const PortaBackendException('Daemon response missing snapshot.');
    }
    final snap = PortaSnapshot.fromJson(Map<String, dynamic>.from(snapRaw));
    if (publish && !_disposed) {
      _snapshotController.add(snap);
    }
    return snap;
  }

  @override
  Future<PortaSnapshot> fetchSnapshot() =>
      _request(<String, dynamic>{'command': 'snapshot'}, publish: false);

  @override
  Future<PortaSnapshot> selectProfile(String id) =>
      _request(<String, dynamic>{'command': 'select_profile', 'id': id});

  @override
  Future<PortaSnapshot> saveProfile(ProfileDraft draft) => _request(
        <String, dynamic>{'command': 'save_profile', 'input': draft.toJson()},
      );

  @override
  Future<PortaSnapshot> deleteProfile(String id) =>
      _request(<String, dynamic>{'command': 'delete_profile', 'id': id});

  @override
  Future<PortaSnapshot> connect(String id) =>
      _request(<String, dynamic>{'command': 'connect', 'id': id});

  @override
  Future<PortaSnapshot> disconnect() =>
      _request(<String, dynamic>{'command': 'disconnect'});

  @override
  Future<PortaSnapshot> restoreNetwork() =>
      _request(<String, dynamic>{'command': 'restore_network'});

  @override
  Future<PortaSnapshot> signInNetwork() =>
      _request(<String, dynamic>{'command': 'sign_in_network'});

  @override
  Future<PortaSnapshot> clearActivity() =>
      _request(<String, dynamic>{'command': 'clear_activity'});

  @override
  Future<String?> exportEncryptedBackup(String passphrase) async {
    try {
      final res = await _requestRaw(<String, dynamic>{
        'command': 'export_encrypted_backup',
        'passphrase': passphrase,
      });
      final encoded = res['backup'];
      return encoded is String && encoded.trim().isNotEmpty ? encoded : null;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<Map<String, dynamic>?> fetchProfileAccount(String profileId) async {
    final res = await _requestRaw(<String, dynamic>{
      'command': 'account_overview',
      'id': profileId,
    });
    final account = res['account'];
    if (account is! Map) {
      throw const PortaBackendException('Daemon returned invalid account data.');
    }
    return Map<String, dynamic>.from(account);
  }

  @override
  Future<bool?> forgetProfileDevice(String profileId, String deviceId) async {
    await _requestRaw(<String, dynamic>{
      'command': 'forget_device',
      'id': profileId,
      'device_id': deviceId,
    });
    return true;
  }

  @override
  Future<String?> requestPortalDownloadUrl(String profileId) async {
    final res = await _requestRaw(<String, dynamic>{
      'command': 'portal_ticket',
      'id': profileId,
    });
    final url = res['url'];
    if (url is String && url.trim().isNotEmpty) {
      return url.trim();
    }
    return null;
  }

  @override
  Future<String> exportActivityLog(String content) async {
    final rawHome = Platform.environment['HOME']?.trim() ?? '';
    final home = rawHome.isEmpty ? Directory.systemTemp.path : rawHome;
    final downloads = Directory('$home/Downloads');
    final targetDir = downloads.existsSync() ? downloads.path : home;
    final stamp = DateTime.now()
        .toIso8601String()
        .replaceAll(':', '-')
        .split('.')
        .first;
    final file = File('$targetDir/porta-activity-$stamp.log');
    try {
      await file.writeAsString(content);
      return file.path;
    } on FileSystemException catch (e) {
      throw PortaBackendException('Could not export activity log: ${e.message}');
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _pollTimer?.cancel();
    _snapshotController.close();
    _trafficController.close();
  }
}
