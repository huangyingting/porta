import 'dart:convert';
import 'dart:io';

class AccountServiceException implements Exception {
  const AccountServiceException(this.message);

  final String message;

  @override
  String toString() => message;
}

class EnrolledDeviceInfo {
  const EnrolledDeviceInfo({
    required this.id,
    required this.name,
    this.activeSessions = 0,
    this.lastSeen = '',
    this.firstSeen = '',
    this.hardwareBacked = false,
    this.transport = '',
  });

  final String id;
  final String name;
  final int activeSessions;
  final String lastSeen;
  final String firstSeen;
  final bool hardwareBacked;
  final String transport;

  factory EnrolledDeviceInfo.fromJson(Map<String, dynamic> json) {
    return EnrolledDeviceInfo(
      id: (json['id'] ?? '').toString(),
      name: (json['name'] ?? '').toString().trim().isEmpty
          ? (json['id'] ?? '').toString()
          : (json['name'] ?? '').toString(),
      activeSessions: _toInt(json['active_sessions']),
      lastSeen: (json['last_seen'] ?? '').toString(),
      firstSeen: (json['first_seen'] ?? '').toString(),
      hardwareBacked: json['hardware'] != null,
      transport: (json['transport'] ?? '').toString(),
    );
  }
}

class AccountOverview {
  const AccountOverview({
    required this.name,
    required this.status,
    required this.enabled,
    required this.deviceCount,
    required this.maxDevices,
    required this.canForgetDevices,
    required this.readOnly,
    this.monthlyQuotaBytes = 0,
    this.quotaUsedBytes = 0,
    this.rateLimitKbps = 0,
    this.expiresAt = '',
    this.devices = const <EnrolledDeviceInfo>[],
  });

  final String name;
  final String status;
  final bool enabled;
  final int deviceCount;
  final int maxDevices;
  final bool canForgetDevices;
  final bool readOnly;
  final int monthlyQuotaBytes;
  final int quotaUsedBytes;
  final int rateLimitKbps;
  final String expiresAt;
  final List<EnrolledDeviceInfo> devices;

  factory AccountOverview.fromJson(Map<String, dynamic> json) {
    final rawDevices = json['devices'];
    final devices = rawDevices is List
        ? rawDevices
            .whereType<Map<dynamic, dynamic>>()
            .map((d) => EnrolledDeviceInfo.fromJson(Map<String, dynamic>.from(d)))
            .where((d) => d.id.isNotEmpty)
            .toList(growable: false)
        : const <EnrolledDeviceInfo>[];
    return AccountOverview(
      name: (json['name'] ?? '').toString(),
      status: (json['status'] ?? 'active').toString(),
      enabled: json['enabled'] != false,
      deviceCount: _toInt(json['device_count']),
      maxDevices: _toInt(json['max_devices']),
      canForgetDevices: json['can_forget_devices'] == true,
      readOnly: json['read_only'] == true,
      monthlyQuotaBytes: _toInt(json['monthly_quota_bytes']),
      quotaUsedBytes: _toInt(json['quota_used_bytes']),
      rateLimitKbps: _toInt(json['rate_limit_kbps']),
      expiresAt: (json['expires_at'] ?? '').toString(),
      devices: devices,
    );
  }
}

int _toInt(dynamic value) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String) return int.tryParse(value) ?? 0;
  return 0;
}

typedef PortalSessionFetchFn = Future<AccountOverview> Function(
  String origin,
  String token,
);
typedef PortalDeviceForgetFn = Future<void> Function(
  String origin,
  String token,
  String deviceId,
);

/// Authenticates directly against a Porta gateway's client portal
/// (`POST /access` -> `GET /portal/api/account` & `DELETE /portal/api/devices/{id}`)
/// so users can check quota and forget old devices inside the app without
/// opening a browser.
class PortaAccountService {
  const PortaAccountService({
    this.customFetch,
    this.customForget,
  });

  final PortalSessionFetchFn? customFetch;
  final PortalDeviceForgetFn? customForget;

  static const Duration _timeout = Duration(seconds: 10);

  static Uri _canonicalOrigin(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null || uri.scheme != 'https' || uri.host.isEmpty) {
      throw const AccountServiceException(
        'A valid https:// gateway origin is required to query account status.',
      );
    }
    return Uri(
      scheme: 'https',
      host: uri.host,
      port: uri.hasPort && uri.port != 443 ? uri.port : null,
    );
  }

  static Future<String> _signInCookie(
    HttpClient client,
    Uri origin,
    String token,
  ) async {
    final req = await client.postUrl(origin.resolve('/access')).timeout(_timeout);
    req.followRedirects = false;
    req.headers.set('Origin', origin.toString());
    req.headers.set(
      HttpHeaders.contentTypeHeader,
      'application/x-www-form-urlencoded',
    );
    req.write('token=${Uri.encodeQueryComponent(token)}');
    final resp = await req.close().timeout(_timeout);
    await resp.drain<void>();
    if (resp.statusCode != 303 && resp.statusCode != 200) {
      throw AccountServiceException(
        resp.statusCode == 401 || resp.statusCode == 403
            ? 'Gateway rejected the access token.'
            : 'Portal sign-in failed (HTTP ${resp.statusCode}).',
      );
    }
    final cookies = resp.headers[HttpHeaders.setCookieHeader];
    if (cookies == null || cookies.isEmpty) {
      throw const AccountServiceException(
        'Gateway did not return a portal session cookie.',
      );
    }
    for (final raw in cookies) {
      final pair = raw.split(';').first.trim();
      if (pair.startsWith('porta_session=')) {
        return pair;
      }
    }
    throw const AccountServiceException(
      'Gateway did not return a porta_session cookie.',
    );
  }

  static Future<void> _signOutCookie(
    HttpClient client,
    Uri origin,
    String cookie,
  ) async {
    try {
      final req = await client
          .postUrl(origin.resolve('/portal/logout'))
          .timeout(_timeout);
      req.followRedirects = false;
      req.headers.set('Origin', origin.toString());
      req.headers.set(HttpHeaders.cookieHeader, cookie);
      final resp = await req.close().timeout(_timeout);
      await resp.drain<void>();
    } catch (_) {}
  }

  Future<AccountOverview> fetchAccount({
    required String gatewayOrigin,
    required String token,
  }) async {
    if (customFetch != null) {
      return customFetch!(gatewayOrigin, token);
    }
    if (token.trim().isEmpty) {
      throw const AccountServiceException(
        'Access token is unavailable for this profile.',
      );
    }
    final origin = _canonicalOrigin(gatewayOrigin);
    final client = HttpClient()..connectionTimeout = _timeout;
    String? cookie;
    try {
      cookie = await _signInCookie(client, origin, token.trim());
      final req = await client
          .getUrl(origin.resolve('/portal/api/account'))
          .timeout(_timeout);
      req.followRedirects = false;
      req.headers.set(HttpHeaders.cookieHeader, cookie);
      final resp = await req.close().timeout(_timeout);
      final body = await utf8.decoder.bind(resp).join().timeout(_timeout);
      if (resp.statusCode != 200) {
        throw AccountServiceException(
          'Could not load account details (HTTP ${resp.statusCode}).',
        );
      }
      final decoded = jsonDecode(body);
      if (decoded is! Map) {
        throw const AccountServiceException('Invalid account response.');
      }
      return AccountOverview.fromJson(Map<String, dynamic>.from(decoded));
    } on AccountServiceException {
      rethrow;
    } catch (e) {
      throw AccountServiceException('Could not reach gateway portal: $e');
    } finally {
      if (cookie != null) {
        await _signOutCookie(client, origin, cookie);
      }
      client.close(force: true);
    }
  }

  Future<void> forgetDevice({
    required String gatewayOrigin,
    required String token,
    required String deviceId,
  }) async {
    if (customForget != null) {
      return customForget!(gatewayOrigin, token, deviceId);
    }
    if (token.trim().isEmpty || deviceId.trim().isEmpty) {
      throw const AccountServiceException('Missing token or device ID.');
    }
    final origin = _canonicalOrigin(gatewayOrigin);
    final client = HttpClient()..connectionTimeout = _timeout;
    String? cookie;
    try {
      cookie = await _signInCookie(client, origin, token.trim());
      final encodedId = Uri.encodeComponent(deviceId.trim());
      final req = await client
          .deleteUrl(origin.resolve('/portal/api/devices/$encodedId'))
          .timeout(_timeout);
      req.followRedirects = false;
      req.headers.set('Origin', origin.toString());
      req.headers.set(HttpHeaders.cookieHeader, cookie);
      final resp = await req.close().timeout(_timeout);
      final body = await utf8.decoder.bind(resp).join().timeout(_timeout);
      if (resp.statusCode != 200 && resp.statusCode != 204) {
        String detail = 'HTTP ${resp.statusCode}';
        try {
          final parsed = jsonDecode(body);
          if (parsed is Map && parsed['error'] != null) {
            detail = parsed['error'].toString();
          }
        } catch (_) {}
        throw AccountServiceException('Could not remove device: $detail');
      }
    } on AccountServiceException {
      rethrow;
    } catch (e) {
      throw AccountServiceException('Could not remove device: $e');
    } finally {
      if (cookie != null) {
        await _signOutCookie(client, origin, cookie);
      }
      client.close(force: true);
    }
  }
}
