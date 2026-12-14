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

/// Checks the user's own Porta gateway (`/v1/version`) for newer client
/// releases without contacting third-party servers.
class UpdateChecker {
  const UpdateChecker({this.fetchVersion = defaultFetchVersion});

  final VersionFetcher fetchVersion;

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
