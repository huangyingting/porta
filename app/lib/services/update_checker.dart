import 'dart:convert';
import 'dart:io';

class UpdateInfo {
  const UpdateInfo({
    required this.latestVersion,
    required this.currentVersion,
    required this.downloadUrl,
  });

  final String latestVersion;
  final String currentVersion;
  final String downloadUrl;
}

typedef VersionFetcher = Future<String?> Function(
  Uri versionUri,
  Duration timeout,
);

/// Compares two semantic version strings (`MAJOR.MINOR.PATCH`), ignoring any
/// leading `v` or build metadata (`+...`). Returns `< 0`, `0`, or `> 0`.
int compareSemver(String a, String b) {
  List<int> parse(String raw) {
    final cleaned = raw
        .trim()
        .replaceFirst(RegExp(r'^[vV]'), '')
        .split(RegExp(r'[+-]'))
        .first;
    final parts = cleaned.split('.');
    return <int>[
      for (var i = 0; i < 3; i++)
        i < parts.length ? (int.tryParse(parts[i]) ?? 0) : 0,
    ];
  }

  final pa = parse(a);
  final pb = parse(b);
  for (var i = 0; i < 3; i++) {
    if (pa[i] != pb[i]) return pa[i].compareTo(pb[i]);
  }
  return 0;
}

bool isNewerVersion(String candidate, String current) {
  final c = candidate.trim();
  final cur = current.trim();
  if (c.isEmpty || cur.isEmpty) return false;
  return compareSemver(c, cur) > 0;
}

typedef PortalTicketFetcher = Future<String?> Function(
  Uri ticketUri,
  String token,
  Duration timeout,
);

/// Checks the user's own Porta gateway (`/v1/version`) for newer client
/// releases without contacting third-party servers.
class UpdateChecker {
  const UpdateChecker({
    this.fetchVersion = defaultFetchVersion,
    this.fetchPortalTicket = defaultFetchPortalTicket,
  });

  final VersionFetcher fetchVersion;
  final PortalTicketFetcher fetchPortalTicket;

  static Future<String?> defaultFetchPortalTicket(
    Uri ticketUri,
    String token,
    Duration timeout,
  ) async {
    final trimmed = token.trim();
    if (trimmed.isEmpty) return null;
    final client = HttpClient()..connectionTimeout = timeout;
    try {
      final request = await client.postUrl(ticketUri).timeout(timeout);
      request.followRedirects = false;
      request.contentLength = 0;
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $trimmed');
      final response = await request.close().timeout(timeout);
      if (response.statusCode != 200) return null;
      final bytes = <int>[];
      await for (final chunk in response.timeout(timeout)) {
        bytes.addAll(chunk);
        if (bytes.length > 8192) return null;
      }
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<String, dynamic>) {
        final rawUrl = decoded['url'];
        if (decoded['scope'] == 'downloads' &&
            rawUrl is String &&
            rawUrl.trim().isNotEmpty) {
          return rawUrl.trim();
        }
      }
      return null;
    } catch (_) {
      return null;
    } finally {
      client.close(force: true);
    }
  }

  /// Mints a short-lived authenticated `/join#invite=<ticket>` portal download
  /// link directly using the client profile's saved access token.
  Future<String?> requestPortalDownloadUrl({
    required String gatewayOrigin,
    required String token,
    Duration timeout = const Duration(seconds: 6),
  }) async {
    final origin = gatewayOrigin.trim().replaceFirst(RegExp(r'/+$'), '');
    final base = Uri.tryParse(origin);
    if (base == null || base.scheme.toLowerCase() != 'https' || base.host.isEmpty) {
      return null;
    }
    final ticketUri = Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: '/v1/portal-ticket',
    );
    final url = await fetchPortalTicket(ticketUri, token, timeout);
    if (url == null) return null;
    final returned = Uri.tryParse(url);
    if (returned == null ||
        returned.scheme.toLowerCase() != 'https' ||
        returned.host.toLowerCase() != base.host.toLowerCase() ||
        returned.port != base.port ||
        returned.path != '/join' ||
        returned.hasQuery ||
        !returned.fragment.startsWith('invite=') ||
        returned.fragment.length <= 'invite='.length) {
      return null;
    }
    return url;
  }

  static Future<String?> defaultFetchVersion(
    Uri versionUri,
    Duration timeout,
  ) async {
    final client = HttpClient()..connectionTimeout = timeout;
    try {
      final request = await client.getUrl(versionUri).timeout(timeout);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      final response = await request.close().timeout(timeout);
      if (response.statusCode != 200) return null;
      final bytes = <int>[];
      await for (final chunk in response.timeout(timeout)) {
        bytes.addAll(chunk);
        if (bytes.length > 4096) return null;
      }
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<String, dynamic>) {
        final v = decoded['version'];
        if (v is String && v.trim().isNotEmpty) {
          return v.trim();
        }
      }
      return null;
    } catch (_) {
      return null;
    } finally {
      client.close(force: true);
    }
  }

  Future<UpdateInfo?> check({
    required String gatewayOrigin,
    required String currentVersion,
    Duration timeout = const Duration(seconds: 5),
  }) async {
    final origin = gatewayOrigin.trim().replaceFirst(RegExp(r'/+$'), '');
    final base = Uri.tryParse(origin);
    if (base == null || base.scheme.toLowerCase() != 'https' || base.host.isEmpty) {
      return null;
    }
    final versionUri = Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: '/v1/version',
    );
    final latest = await fetchVersion(versionUri, timeout);
    if (latest == null || !isNewerVersion(latest, currentVersion)) {
      return null;
    }
    final downloadUri = Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: '/portal/downloads',
    );
    return UpdateInfo(
      latestVersion: latest,
      currentVersion: currentVersion,
      downloadUrl: downloadUri.toString(),
    );
  }
}
