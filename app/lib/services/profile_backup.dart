import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../models/porta_models.dart';

/// Exception thrown when an encrypted `.porta-backup` payload is malformed,
/// tampered with, or decrypted with the wrong passphrase.
class ProfileBackupException implements Exception {
  const ProfileBackupException(this.message);

  final String message;

  @override
  String toString() => message;
}

/// Passphrase-protected, authenticated `.porta-backup` exporter and importer.
///
/// Format (`v1`):
/// - Derives a single 32-byte master key via 1-block PBKDF2-HMAC-SHA256
///   (`100_000` iterations, random 16-byte salt), then expands independent
///   32-byte `encKey` and `macKey` via domain-separated HMAC-SHA256.
/// - Encrypts UTF-8 JSON payload using a keyed HMAC-SHA256 CTR keystream with
///   a random 16-byte nonce.
/// - Authenticates `(version || iterations || salt || nonce || ciphertext)`
///   with HMAC-SHA256 (Encrypt-then-MAC) verified in constant time.
class ProfileBackupCodec {
  static const int formatVersion = 1;
  static const int defaultIterations = 100000;
  static const int maxAcceptedIterations = 500000;
  static const int _saltBytes = 16;
  static const int _nonceBytes = 16;

  static Uint8List pbkdf2HmacSha256({
    required List<int> password,
    required List<int> salt,
    required int iterations,
    required int length,
  }) {
    const hashLen = 32;
    final blocks = (length + hashLen - 1) ~/ hashLen;
    final out = Uint8List(blocks * hashLen);
    final hmac = Hmac(sha256, password);

    for (var block = 1; block <= blocks; block++) {
      final saltBlock = Uint8List(salt.length + 4)
        ..setRange(0, salt.length, salt)
        ..[salt.length] = (block >> 24) & 0xff
        ..[salt.length + 1] = (block >> 16) & 0xff
        ..[salt.length + 2] = (block >> 8) & 0xff
        ..[salt.length + 3] = block & 0xff;
      var u = Uint8List.fromList(hmac.convert(saltBlock).bytes);
      final t = Uint8List.fromList(u);
      for (var i = 1; i < iterations; i++) {
        u = Uint8List.fromList(hmac.convert(u).bytes);
        for (var j = 0; j < hashLen; j++) {
          t[j] ^= u[j];
        }
      }
      out.setRange((block - 1) * hashLen, block * hashLen, t);
    }
    return Uint8List.sublistView(out, 0, length);
  }

  static ({Uint8List encKey, Uint8List macKey}) _deriveKeys({
    required String passphrase,
    required Uint8List salt,
    required int iterations,
  }) {
    final masterKey = pbkdf2HmacSha256(
      password: utf8.encode(passphrase),
      salt: salt,
      iterations: iterations,
      length: 32,
    );
    final expander = Hmac(sha256, masterKey);
    final encKey = Uint8List.fromList(
      expander.convert(utf8.encode('porta-backup-enc-v1')).bytes,
    );
    final macKey = Uint8List.fromList(
      expander.convert(utf8.encode('porta-backup-mac-v1')).bytes,
    );
    return (encKey: encKey, macKey: macKey);
  }

  static bool constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static Uint8List _randomBytes(int count) {
    final rng = Random.secure();
    return Uint8List.fromList(List<int>.generate(count, (_) => rng.nextInt(256)));
  }

  static Uint8List _xorCtrStream({
    required Uint8List encKey,
    required Uint8List nonce,
    required Uint8List input,
  }) {
    final out = Uint8List(input.length);
    final hmac = Hmac(sha256, encKey);
    final counterInput = Uint8List(nonce.length + 4)
      ..setRange(0, nonce.length, nonce);
    var offset = 0;
    var counter = 0;
    while (offset < input.length) {
      counterInput[nonce.length] = (counter >> 24) & 0xff;
      counterInput[nonce.length + 1] = (counter >> 16) & 0xff;
      counterInput[nonce.length + 2] = (counter >> 8) & 0xff;
      counterInput[nonce.length + 3] = counter & 0xff;
      final block = hmac.convert(counterInput).bytes;
      final take = min(block.length, input.length - offset);
      for (var i = 0; i < take; i++) {
        out[offset + i] = input[offset + i] ^ block[i];
      }
      offset += take;
      counter++;
    }
    return out;
  }

  static Uint8List _computeMac({
    required Uint8List macKey,
    required int version,
    required int iterations,
    required Uint8List salt,
    required Uint8List nonce,
    required Uint8List ciphertext,
  }) {
    final header = utf8.encode('porta-backup-v$version:$iterations:');
    final buf = BytesBuilder(copy: false)
      ..add(header)
      ..add(salt)
      ..add(nonce)
      ..add(ciphertext);
    return Uint8List.fromList(Hmac(sha256, macKey).convert(buf.toBytes()).bytes);
  }

  /// Encrypts raw profile JSON maps (including tokens and fleet/manifest
  /// metadata) with [passphrase] into a `.porta-backup` string.
  static String encryptRawProfiles({
    required List<Map<String, dynamic>> rawProfiles,
    required String passphrase,
    int iterations = defaultIterations,
  }) {
    if (passphrase.length < 6) {
      throw const ProfileBackupException(
        'Passphrase must be at least 6 characters long.',
      );
    }
    if (rawProfiles.isEmpty) {
      throw const ProfileBackupException('There are no profiles to export.');
    }
    final sanitized = rawProfiles.map((entry) {
      final map = Map<String, dynamic>.from(entry)
        ..remove('selected')
        ..remove('active')
        ..remove('status');
      return map;
    }).toList(growable: false);

    final payloadObj = <String, dynamic>{
      'exportedAt': DateTime.now().toUtc().toIso8601String(),
      'profiles': sanitized,
    };
    final plaintext = Uint8List.fromList(utf8.encode(jsonEncode(payloadObj)));
    final salt = _randomBytes(_saltBytes);
    final nonce = _randomBytes(_nonceBytes);
    final keys = _deriveKeys(
      passphrase: passphrase,
      salt: salt,
      iterations: iterations,
    );
    final ciphertext = _xorCtrStream(
      encKey: keys.encKey,
      nonce: nonce,
      input: plaintext,
    );
    final mac = _computeMac(
      macKey: keys.macKey,
      version: formatVersion,
      iterations: iterations,
      salt: salt,
      nonce: nonce,
      ciphertext: ciphertext,
    );

    final envelope = <String, dynamic>{
      'format': 'porta-backup',
      'version': formatVersion,
      'kdf': 'pbkdf2-hmac-sha256',
      'iterations': iterations,
      'salt': base64Url.encode(salt),
      'nonce': base64Url.encode(nonce),
      'ciphertext': base64Url.encode(ciphertext),
      'mac': base64Url.encode(mac),
    };
    return const JsonEncoder.withIndent('  ').convert(envelope);
  }

  /// Encrypts [profiles] (and optional per-profile access tokens keyed by
  /// `profile.id`) with [passphrase] into a portable JSON `.porta-backup`.
  static String encryptProfiles({
    required List<PortaProfile> profiles,
    required String passphrase,
    Map<String, String> tokensByProfileId = const <String, String>{},
    int iterations = defaultIterations,
  }) {
    final rawProfiles = profiles.map((p) {
      final map = p.toJson();
      final tok = tokensByProfileId[p.id];
      if (tok != null && tok.isNotEmpty) {
        map['token'] = tok;
      }
      return map;
    }).toList(growable: false);
    return encryptRawProfiles(
      rawProfiles: rawProfiles,
      passphrase: passphrase,
      iterations: iterations,
    );
  }

  /// Runs [encryptRawProfiles] in a background isolate so the Flutter UI thread
  /// remains completely responsive during PBKDF2 key derivation.
  static Future<String> encryptRawProfilesAsync({
    required List<Map<String, dynamic>> rawProfiles,
    required String passphrase,
    int iterations = defaultIterations,
  }) {
    return Isolate.run(
      () => encryptRawProfiles(
        rawProfiles: rawProfiles,
        passphrase: passphrase,
        iterations: iterations,
      ),
    );
  }

  /// Runs [decryptProfiles] in a background isolate so the Flutter UI thread
  /// never stalls during PBKDF2 verification.
  static Future<List<ProfileDraft>> decryptProfilesAsync({
    required String encoded,
    required String passphrase,
  }) {
    return Isolate.run(
      () => decryptProfiles(encoded: encoded, passphrase: passphrase),
    );
  }

  /// Reconstructs a canonical `porta://profile?...` URI when a backup profile
  /// carries fleet/manifest/DoH/SNI/pin/relay metadata so every native backend
  /// restores the complete configuration cleanly.
  static String _buildRestorableServerField(
    PortaProfile profile,
    Map<String, dynamic> raw,
  ) {
    final token = (raw['token'] ?? '').toString().trim();
    final manifestKey = (raw['manifestKey'] ?? '').toString().trim();
    final manifestSecret = (raw['manifestSecret'] ?? '').toString().trim();
    final dohUrls = (raw['dohUrls'] is List)
        ? (raw['dohUrls'] as List).map((e) => e.toString().trim()).where((e) => e.isNotEmpty).toList()
        : const <String>[];
    final wsPath = (raw['wsPath'] ?? '').toString().trim();
    final tlsSni = (raw['tlsSni'] ?? '').toString().trim();
    final thumbprint = (raw['thumbprint'] ?? '').toString().trim();
    final relays = (raw['relays'] is List)
        ? (raw['relays'] as List).map((e) => e.toString().trim()).where((e) => e.isNotEmpty).toList()
        : const <String>[];
    final hasFleetMeta = profile.manifestSources.isNotEmpty ||
        manifestKey.isNotEmpty ||
        manifestSecret.isNotEmpty ||
        dohUrls.isNotEmpty ||
        wsPath.isNotEmpty ||
        tlsSni.isNotEmpty ||
        thumbprint.isNotEmpty ||
        relays.isNotEmpty;
    if (!hasFleetMeta) {
      return profile.serverUrl;
    }
    final params = <String>[
      'v=1',
      if (profile.name.isNotEmpty) 'name=${Uri.encodeQueryComponent(profile.name)}',
      if (profile.serverUrl.isNotEmpty) 'server=${Uri.encodeQueryComponent(profile.serverUrl)}',
      if (token.isNotEmpty) 'token=${Uri.encodeQueryComponent(token)}',
      for (final b in profile.backupServers)
        'backup=${Uri.encodeQueryComponent(b)}',
      for (final m in profile.manifestSources)
        'manifest=${Uri.encodeQueryComponent(m)}',
      if (manifestKey.isNotEmpty)
        'manifest_key=${Uri.encodeQueryComponent(manifestKey)}',
      if (manifestSecret.isNotEmpty)
        'manifest_secret=${Uri.encodeQueryComponent(manifestSecret)}',
      for (final d in dohUrls) 'doh=${Uri.encodeQueryComponent(d)}',
      if (wsPath.isNotEmpty) 'ws_path=${Uri.encodeQueryComponent(wsPath)}',
      if (tlsSni.isNotEmpty) 'sni=${Uri.encodeQueryComponent(tlsSni)}',
      if (thumbprint.isNotEmpty)
        'thumbprint=${Uri.encodeQueryComponent(thumbprint)}',
      if (profile.relay.isNotEmpty)
        'relay=${Uri.encodeQueryComponent(profile.relay)}',
      for (final r in relays) 'relay=${Uri.encodeQueryComponent(r)}',
      if (profile.transport.isNotEmpty)
        'transport=${Uri.encodeQueryComponent(profile.transport)}',
      ...appendEvasionQueryParams(
        evasion: profile.evasion,
        tlsEch: profile.tlsEch,
        echConfig: profile.echConfig,
      ),
      if (profile.bypassChina) 'bypass_china=1',
      if (profile.allowLan) 'allow_lan=1',
      for (final r in profile.excludeRoutes)
        'exclude=${Uri.encodeQueryComponent(r)}',
      for (final d in profile.excludeDomains)
        'exclude_domain=${Uri.encodeQueryComponent(d)}',
    ];
    return 'porta://profile?${params.join('&')}';
  }

  /// Encodes DPI evasion (`off`/`auto`/`aggressive` or fine-grained JSON) and
  /// RFC 9849 ECH parameters into canonical `porta://profile?...` query items.
  static List<String> appendEvasionQueryParams({
    required String evasion,
    required String tlsEch,
    required String echConfig,
  }) {
    final params = <String>[];
    final trimmedEvasion = evasion.trim();
    if (trimmedEvasion.startsWith('{')) {
      try {
        final decoded = jsonDecode(trimmedEvasion);
        if (decoded is Map) {
          final frag = (decoded['tls_fragment'] ?? '').toString().trim();
          final sni = (decoded['tls_sni_mode'] ?? '').toString().trim();
          final pad = decoded['tls_padding'];
          final quic = (decoded['quic_evasion'] ?? '').toString().trim();
          if (frag.isNotEmpty && frag != 'off') {
            params.add('tls_fragment=${Uri.encodeQueryComponent(frag)}');
          }
          if (sni.isNotEmpty && sni != 'normal') {
            params.add('tls_sni_mode=${Uri.encodeQueryComponent(sni)}');
          }
          if (pad is num && pad.toInt() > 0) {
            params.add('tls_padding=${pad.toInt()}');
          }
          if (quic.isNotEmpty && quic != 'off') {
            params.add('quic_evasion=${Uri.encodeQueryComponent(quic)}');
          }
        }
      } catch (_) {}
    } else if (trimmedEvasion.isNotEmpty &&
        trimmedEvasion != 'off' &&
        trimmedEvasion != 'custom') {
      params.add('evasion=${Uri.encodeQueryComponent(trimmedEvasion)}');
    }
    final trimmedEch = tlsEch.trim();
    final trimmedEchConfig = echConfig.trim();
    if (trimmedEch.isNotEmpty &&
        (trimmedEch != 'off' || trimmedEchConfig.isNotEmpty)) {
      params.add('tls_ech=${Uri.encodeQueryComponent(trimmedEch)}');
    }
    if (trimmedEchConfig.isNotEmpty) {
      params.add('ech_config=${Uri.encodeQueryComponent(trimmedEchConfig)}');
    }
    return params;
  }

  /// Decrypts and authenticates a `.porta-backup` JSON string using [passphrase]
  /// and returns the restored `ProfileDraft` entries.
  static List<ProfileDraft> decryptProfiles({
    required String encoded,
    required String passphrase,
  }) {
    if (passphrase.isEmpty) {
      throw const ProfileBackupException('Enter the backup passphrase.');
    }
    final Map<String, dynamic> envelope;
    try {
      final decoded = jsonDecode(encoded.trim());
      if (decoded is! Map) {
        throw const FormatException('not an object');
      }
      envelope = Map<String, dynamic>.from(decoded);
    } catch (_) {
      throw const ProfileBackupException(
        'Backup data is not valid Porta backup JSON.',
      );
    }
    if (envelope['format'] != 'porta-backup' ||
        envelope['version'] != formatVersion) {
      throw const ProfileBackupException('Unsupported Porta backup version.');
    }
    final iterations = envelope['iterations'];
    if (iterations is! int ||
        iterations < 1000 ||
        iterations > maxAcceptedIterations) {
      throw const ProfileBackupException('Invalid KDF parameters in backup.');
    }
    final Uint8List salt;
    final Uint8List nonce;
    final Uint8List ciphertext;
    final Uint8List mac;
    try {
      salt = base64Url.decode((envelope['salt'] ?? '').toString());
      nonce = base64Url.decode((envelope['nonce'] ?? '').toString());
      ciphertext = base64Url.decode((envelope['ciphertext'] ?? '').toString());
      mac = base64Url.decode((envelope['mac'] ?? '').toString());
    } catch (_) {
      throw const ProfileBackupException('Backup encoding is corrupted.');
    }
    if (salt.length != _saltBytes ||
        nonce.length != _nonceBytes ||
        mac.length != 32) {
      throw const ProfileBackupException('Backup header lengths are invalid.');
    }

    final keys = _deriveKeys(
      passphrase: passphrase,
      salt: salt,
      iterations: iterations,
    );
    final expectedMac = _computeMac(
      macKey: keys.macKey,
      version: formatVersion,
      iterations: iterations,
      salt: salt,
      nonce: nonce,
      ciphertext: ciphertext,
    );
    if (!constantTimeEquals(mac, expectedMac)) {
      throw const ProfileBackupException(
        'Incorrect passphrase or tampered backup data.',
      );
    }

    final plaintext = _xorCtrStream(
      encKey: keys.encKey,
      nonce: nonce,
      input: ciphertext,
    );
    final Map<String, dynamic> payload;
    try {
      payload = Map<String, dynamic>.from(
        jsonDecode(utf8.decode(plaintext)) as Map,
      );
    } catch (_) {
      throw const ProfileBackupException('Decrypted backup payload is invalid.');
    }
    final rawList = payload['profiles'];
    if (rawList is! List || rawList.isEmpty) {
      throw const ProfileBackupException('Backup contains no profiles.');
    }

    final drafts = <ProfileDraft>[];
    for (final entry in rawList.whereType<Map<dynamic, dynamic>>()) {
      final map = Map<String, dynamic>.from(entry);
      final profile = PortaProfile.fromJson(map);
      if (profile.serverUrl.isEmpty && profile.manifestSources.isEmpty) {
        continue;
      }
      drafts.add(
        ProfileDraft(
          name: profile.name.isNotEmpty ? profile.name : 'Porta',
          serverUrl: _buildRestorableServerField(profile, map),
          backupServers: profile.backupServers,
          transport: profile.transport,
          token: (map['token'] ?? '').toString().trim(),
          allowLan: profile.allowLan,
          connectAtLogin: profile.connectAtLogin,
          bypassChina: profile.bypassChina,
          relay: profile.relay,
          browser: profile.browser,
          evasion: profile.evasion,
          tlsEch: profile.tlsEch,
          echConfig: profile.echConfig,
          excludeRoutes: profile.excludeRoutes,
          excludeDomains: profile.excludeDomains,
          trustedWifiSsids: profile.trustedWifiSsids,
          strictLeakGuard: profile.strictLeakGuard,
          onDemandMode: profile.onDemandMode,
          localProxy: isValidLocalProxyAddr(profile.localProxy) &&
                  (profile.allowLan ||
                      isLoopbackLocalProxyAddr(profile.localProxy))
              ? profile.localProxy
              : '',
          appMode: profile.appMode,
          apps: profile.apps,
        ),
      );
    }
    if (drafts.isEmpty) {
      throw const ProfileBackupException(
        'No importable profiles were found in the backup.',
      );
    }
    return drafts;
  }
}
