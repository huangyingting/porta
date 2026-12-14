import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'profile_backup.dart';

class AppLockConfig {
  const AppLockConfig({
    this.enabled = false,
    this.useBiometrics = true,
    this.pinSaltBase64 = '',
    this.pinHashBase64 = '',
  });

  final bool enabled;
  final bool useBiometrics;
  final String pinSaltBase64;
  final String pinHashBase64;

  bool get hasPin => pinSaltBase64.isNotEmpty && pinHashBase64.isNotEmpty;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'enabled': enabled,
        'useBiometrics': useBiometrics,
        'pinSalt': pinSaltBase64,
        'pinHash': pinHashBase64,
      };

  factory AppLockConfig.fromJson(Map<String, dynamic> json) {
    return AppLockConfig(
      enabled: json['enabled'] == true,
      useBiometrics: json['useBiometrics'] != false,
      pinSaltBase64: (json['pinSalt'] ?? '').toString(),
      pinHashBase64: (json['pinHash'] ?? '').toString(),
    );
  }
}

/// Manages optional Biometric + salted-PBKDF2 PIN App Lock state.
///
/// Uses native platform storage callbacks (`readStorage`/`writeStorage`) on
/// Android, iOS, and macOS (Application Support / `filesDir`), and desktop
/// user-config storage on Linux/Windows. Fails closed if an existing lock
/// configuration cannot be decoded.
class AppLockService {
  AppLockService({
    this.storageFile,
    this.readStorage,
    this.writeStorage,
  });

  static const int _pinIterations = 60000;
  final File? storageFile;
  final Future<String?> Function()? readStorage;
  final Future<void> Function(String content)? writeStorage;
  AppLockConfig _config = const AppLockConfig();
  bool _locked = false;

  AppLockConfig get config => _config;
  bool get enabled => _config.enabled;
  bool get locked => _locked;

  File _resolveFile() {
    if (storageFile != null) return storageFile!;
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        Directory.systemTemp.path;
    final sep = Platform.pathSeparator;
    final baseDir = Platform.isWindows
        ? (Platform.environment['LOCALAPPDATA'] ?? home)
        : '$home$sep.config';
    return File('$baseDir${sep}porta${sep}app-lock.json');
  }

  Future<void> load() async {
    String? raw;
    var hadExisting = false;
    if (readStorage != null) {
      try {
        raw = await readStorage!();
        hadExisting = raw != null && raw.trim().isNotEmpty;
      } catch (_) {
        // Fail closed if native lock storage threw an error while reading.
        _config = const AppLockConfig(enabled: true, useBiometrics: true);
        _locked = true;
        return;
      }
    } else {
      final file = _resolveFile();
      if (!file.existsSync()) {
        _config = const AppLockConfig();
        _locked = false;
        return;
      }
      hadExisting = true;
      try {
        raw = file.readAsStringSync();
      } catch (_) {
        _config = const AppLockConfig(enabled: true, useBiometrics: true);
        _locked = true;
        return;
      }
    }
    if (!hadExisting || raw == null || raw.trim().isEmpty) {
      _config = const AppLockConfig();
      _locked = false;
      return;
    }
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map) {
        throw const FormatException('App lock config is not a JSON object');
      }
      _config = AppLockConfig.fromJson(Map<String, dynamic>.from(decoded));
      _locked = _config.enabled;
    } catch (_) {
      // Fail closed when an existing lock file is corrupted rather than silently unlocking.
      _config = const AppLockConfig(enabled: true, useBiometrics: true);
      _locked = true;
    }
  }

  Future<void> _persist(AppLockConfig next) async {
    final encoded = jsonEncode(next.toJson());
    if (writeStorage != null) {
      await writeStorage!(encoded);
    } else {
      final file = _resolveFile();
      file.parent.createSync(recursive: true);
      file.writeAsStringSync(encoded, flush: true);
      if (Platform.isLinux) {
        try {
          Process.runSync('chmod', <String>['600', file.path]);
        } catch (_) {}
      }
    }
    _config = next;
  }

  Future<void> enable({
    String? pin,
    bool useBiometrics = true,
  }) async {
    var saltB64 = _config.pinSaltBase64;
    var hashB64 = _config.pinHashBase64;
    if (pin != null && pin.isNotEmpty) {
      final rng = Random.secure();
      final salt = Uint8List.fromList(
        List<int>.generate(16, (_) => rng.nextInt(256)),
      );
      final derived = await Isolate.run(
        () => ProfileBackupCodec.pbkdf2HmacSha256(
          password: utf8.encode(pin),
          salt: salt,
          iterations: _pinIterations,
          length: 32,
        ),
      );
      saltB64 = base64Url.encode(salt);
      hashB64 = base64Url.encode(derived);
    }
    await _persist(
      AppLockConfig(
        enabled: true,
        useBiometrics: useBiometrics,
        pinSaltBase64: saltB64,
        pinHashBase64: hashB64,
      ),
    );
    _locked = false;
  }

  Future<void> disable() async {
    await _persist(const AppLockConfig(enabled: false));
    _locked = false;
  }

  void lockIfEnabled() {
    if (_config.enabled) {
      _locked = true;
    }
  }

  void markUnlocked() {
    _locked = false;
  }

  bool verifyPin(String candidate) {
    if (!_config.hasPin || candidate.isEmpty) return false;
    try {
      final salt = base64Url.decode(_config.pinSaltBase64);
      final expected = base64Url.decode(_config.pinHashBase64);
      final actual = ProfileBackupCodec.pbkdf2HmacSha256(
        password: utf8.encode(candidate),
        salt: salt,
        iterations: _pinIterations,
        length: 32,
      );
      if (ProfileBackupCodec.constantTimeEquals(actual, expected)) {
        _locked = false;
        return true;
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  Future<bool> verifyPinAsync(String candidate) async {
    if (!_config.hasPin || candidate.isEmpty) return false;
    try {
      final salt = base64Url.decode(_config.pinSaltBase64);
      final expected = base64Url.decode(_config.pinHashBase64);
      final actual = await Isolate.run(
        () => ProfileBackupCodec.pbkdf2HmacSha256(
          password: utf8.encode(candidate),
          salt: salt,
          iterations: _pinIterations,
          length: 32,
        ),
      );
      if (ProfileBackupCodec.constantTimeEquals(actual, expected)) {
        _locked = false;
        return true;
      }
      return false;
    } catch (_) {
      return false;
    }
  }
}
