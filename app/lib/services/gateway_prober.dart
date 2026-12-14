import 'dart:io';

import '../models/porta_models.dart';

typedef GatewayEndpointProber = Future<GatewayProbeResult> Function(
  String url,
  Duration timeout,
);

/// Measures TCP handshake RTT to one or more Porta gateway HTTPS origins.
class GatewayProber {
  const GatewayProber({this.probeEndpoint = defaultProbe});

  final GatewayEndpointProber probeEndpoint;

  static Future<GatewayProbeResult> defaultProbe(
    String url,
    Duration timeout,
  ) async {
    final trimmed = url.trim();
    final uri = Uri.tryParse(trimmed);
    if (uri == null || uri.host.isEmpty) {
      return GatewayProbeResult(
        url: trimmed,
        host: trimmed,
        reachable: false,
        error: 'Invalid gateway URL',
      );
    }
    final port = uri.hasPort ? uri.port : 443;
    final sw = Stopwatch()..start();
    Socket? socket;
    try {
      socket = await Socket.connect(uri.host, port, timeout: timeout);
      sw.stop();
      return GatewayProbeResult(
        url: trimmed,
        host: uri.host,
        latencyMs: sw.elapsedMilliseconds.clamp(1, 60000),
        reachable: true,
      );
    } catch (e) {
      sw.stop();
      return GatewayProbeResult(
        url: trimmed,
        host: uri.host,
        reachable: false,
        error: e.toString(),
      );
    } finally {
      socket?.destroy();
    }
  }

  Future<Map<String, GatewayProbeResult>> probeAll(
    Iterable<String> urls, {
    Duration timeout = const Duration(seconds: 3),
  }) async {
    final unique = <String>[];
    final seen = <String>{};
    for (final raw in urls) {
      final trimmed = raw.trim();
      if (trimmed.isEmpty ||
          !trimmed.toLowerCase().startsWith('https://') ||
          !seen.add(trimmed)) {
        continue;
      }
      unique.add(trimmed);
      if (unique.length >= 12) break;
    }
    if (unique.isEmpty) return const <String, GatewayProbeResult>{};
    final results = await Future.wait(
      unique.map((u) => probeEndpoint(u, timeout)),
    );
    return <String, GatewayProbeResult>{
      for (final res in results) res.url: res,
    };
  }
}
