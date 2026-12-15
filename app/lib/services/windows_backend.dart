import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import '../models/porta_models.dart';
import 'porta_backend.dart';

typedef _CreateNative = Pointer<Void> Function();
typedef _CreateDart = Pointer<Void> Function();

typedef _LastInitErrorNative = Pointer<Utf8> Function();
typedef _LastInitErrorDart = Pointer<Utf8> Function();

typedef _CallJsonNative = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);
typedef _CallJsonDart = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);

typedef _PollEventNative = Pointer<Utf8> Function(Pointer<Void>);
typedef _PollEventDart = Pointer<Utf8> Function(Pointer<Void>);

typedef _DestroyNative = Void Function(Pointer<Void>);
typedef _DestroyDart = void Function(Pointer<Void>);

typedef _FreeStringNative = Void Function(Pointer<Utf8>);
typedef _FreeStringDart = void Function(Pointer<Utf8>);

/// Native FFI client bound to `porta_windows.dll` (Wintun + WFP + DPAPI).
class WindowsFfiBackend extends PortaBackend {
  DynamicLibrary? _lib;
  Pointer<Void> _handle = nullptr;
  bool _symbolsLoaded = false;

  late _CreateDart _create;
  late _LastInitErrorDart _lastInitError;
  late _CallJsonDart _callJson;
  late _PollEventDart _pollEvent;
  late _DestroyDart _destroy;
  late _FreeStringDart _freeString;

  final _snapshotController = StreamController<PortaSnapshot>.broadcast();
  final _trafficController = StreamController<PortaTrafficSample>.broadcast();
  Timer? _eventTimer;
  bool _disposed = false;

  @override
  String get platformName => 'windows';

  @override
  bool get supportsConnectAtLogin => true;

  @override
  Stream<PortaSnapshot> get snapshots => _snapshotController.stream;

  @override
  Stream<PortaTrafficSample> get traffic => _trafficController.stream;

  @override
  Future<void> initialize() async {
    if (_disposed || _handle != nullptr) return;
    if (!_symbolsLoaded) {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final dllPath = '$exeDir\\porta_windows.dll';
      try {
        _lib = File(dllPath).existsSync()
            ? DynamicLibrary.open(dllPath)
            : DynamicLibrary.open('porta_windows.dll');
      } catch (e) {
        throw PortaBackendException(
          'Unable to load porta_windows.dll: $e',
          isServiceUnavailable: true,
        );
      }

      final lib = _lib!;
      _create = lib.lookupFunction<_CreateNative, _CreateDart>('porta_win_create');
      _lastInitError = lib.lookupFunction<_LastInitErrorNative, _LastInitErrorDart>(
        'porta_win_last_init_error',
      );
      _callJson = lib.lookupFunction<_CallJsonNative, _CallJsonDart>(
        'porta_win_call_json',
      );
      _pollEvent = lib.lookupFunction<_PollEventNative, _PollEventDart>(
        'porta_win_poll_event_json',
      );
      _destroy = lib.lookupFunction<_DestroyNative, _DestroyDart>(
        'porta_win_destroy',
      );
      _freeString = lib.lookupFunction<_FreeStringNative, _FreeStringDart>(
        'porta_win_free_string',
      );
      _symbolsLoaded = true;
    }

    _handle = _create();
    if (_handle == nullptr) {
      final errPtr = _lastInitError();
      var message = 'Failed to initialize Porta Windows engine.';
      if (errPtr != nullptr) {
        message = errPtr.toDartString();
        _freeString(errPtr);
      }
      throw PortaBackendException(message, isServiceUnavailable: true);
    }

    _eventTimer?.cancel();
    _eventTimer = Timer.periodic(const Duration(milliseconds: 250), (_) {
      _drainEvents();
    });
  }

  void _drainEvents() {
    if (_disposed || _handle == nullptr) return;
    for (var i = 0; i < 32; i++) {
      final ptr = _pollEvent(_handle);
      if (ptr == nullptr) break;
      final raw = ptr.toDartString();
      _freeString(ptr);
      try {
        final decoded = jsonDecode(raw);
        if (decoded is! Map<String, dynamic>) continue;
        final kind = decoded['event'];
        final payload = decoded['payload'] ?? decoded['data'];
        if (payload is! Map) continue;
        final map = Map<String, dynamic>.from(payload);
        if (kind == 'snapshot') {
          _snapshotController.add(PortaSnapshot.fromJson(map));
        } else if (kind == 'traffic') {
          _trafficController.add(PortaTrafficSample.fromJson(map));
        }
      } catch (_) {}
    }
  }

  Map<String, dynamic> _invokeRaw(Map<String, dynamic> payload) {
    if (_handle == nullptr) {
      throw const PortaBackendException(
        'Porta Windows engine is not initialized.',
        isServiceUnavailable: true,
      );
    }
    final reqPtr = jsonEncode(payload).toNativeUtf8();
    try {
      final resPtr = _callJson(_handle, reqPtr);
      if (resPtr == nullptr) {
        throw const PortaBackendException('Empty response from Porta engine.');
      }
      final raw = resPtr.toDartString();
      _freeString(resPtr);
      final decoded = jsonDecode(raw);
      if (decoded is! Map<String, dynamic>) {
        throw const PortaBackendException('Malformed response from Porta engine.');
      }
      final err = decoded['error'];
      if (err is String && err.isNotEmpty) {
        throw PortaBackendException(err);
      }
      return decoded;
    } finally {
      calloc.free(reqPtr);
    }
  }

  Future<PortaSnapshot> _callSnapshot(Map<String, dynamic> payload) async {
    final decoded = _invokeRaw(payload);
    final snapRaw = decoded['snapshot'];
    if (snapRaw is! Map) {
      throw const PortaBackendException('Response missing snapshot payload.');
    }
    final snap = PortaSnapshot.fromJson(Map<String, dynamic>.from(snapRaw));
    if (!_disposed) {
      _snapshotController.add(snap);
    }
    return snap;
  }

  @override
  Future<PortaSnapshot> fetchSnapshot() =>
      _callSnapshot(<String, dynamic>{'command': 'snapshot'});

  @override
  Future<PortaSnapshot> selectProfile(String id) =>
      _callSnapshot(<String, dynamic>{'command': 'select_profile', 'id': id});

  @override
  Future<PortaSnapshot> saveProfile(ProfileDraft draft) => _callSnapshot(
        <String, dynamic>{'command': 'save_profile', 'input': draft.toJson()},
      );

  @override
  Future<PortaSnapshot> deleteProfile(String id) =>
      _callSnapshot(<String, dynamic>{'command': 'delete_profile', 'id': id});

  @override
  Future<PortaSnapshot> connect(String id) =>
      _callSnapshot(<String, dynamic>{'command': 'connect', 'id': id});

  @override
  Future<PortaSnapshot> disconnect() =>
      _callSnapshot(<String, dynamic>{'command': 'disconnect'});

  @override
  Future<PortaSnapshot> restoreNetwork() =>
      _callSnapshot(<String, dynamic>{'command': 'restore_network'});

  @override
  Future<PortaSnapshot> signInNetwork() =>
      _callSnapshot(<String, dynamic>{'command': 'sign_in_network'});

  @override
  Future<PortaSnapshot> clearActivity() =>
      _callSnapshot(<String, dynamic>{'command': 'clear_activity'});

  @override
  Future<String?> exportEncryptedBackup(String passphrase) async {
    try {
      final res = _invokeRaw(<String, dynamic>{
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
    final res = _invokeRaw(<String, dynamic>{
      'command': 'account_overview',
      'id': profileId,
    });
    final account = res['account'];
    if (account is! Map) {
      throw const PortaBackendException(
        'Windows service returned invalid account data.',
      );
    }
    return Map<String, dynamic>.from(account);
  }

  @override
  Future<bool?> forgetProfileDevice(String profileId, String deviceId) async {
    _invokeRaw(<String, dynamic>{
      'command': 'forget_device',
      'id': profileId,
      'device_id': deviceId,
    });
    return true;
  }

  @override
  Future<String?> requestPortalDownloadUrl(String profileId) async {
    final res = _invokeRaw(<String, dynamic>{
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
    final res = _invokeRaw(<String, dynamic>{'command': 'save_activity_log'});
    return (res['path'] as String?) ?? '';
  }

  @override
  Future<PortaSnapshot?> connectAtLogin() =>
      _callSnapshot(<String, dynamic>{'command': 'connect_at_login'});

  @override
  void dispose() {
    _disposed = true;
    _eventTimer?.cancel();
    if (_handle != nullptr) {
      try {
        _invokeRaw(<String, dynamic>{'command': 'quit'});
      } catch (_) {}
      _destroy(_handle);
      _handle = nullptr;
    }
    _snapshotController.close();
    _trafficController.close();
  }
}
