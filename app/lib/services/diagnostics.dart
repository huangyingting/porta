import 'dart:io';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import 'gateway_prober.dart';

enum DiagnosticSeverity { pass, warn, fail }

class DiagnosticCheck {
  const DiagnosticCheck({
    required this.title,
    required this.detail,
    required this.severity,
    this.remediation = '',
  });

  final String title;
  final String detail;
  final DiagnosticSeverity severity;
  final String remediation;
}

class DiagnosticReport {
  const DiagnosticReport({
    required this.generatedAt,
    required this.platform,
    required this.version,
    required this.checks,
  });

  final DateTime generatedAt;
  final String platform;
  final String version;
  final List<DiagnosticCheck> checks;

  String toRedactedText() {
    final buf = StringBuffer()
      ..writeln('Porta Diagnostics Report')
      ..writeln('Version: v$version ($platform)')
      ..writeln('Timestamp: ${generatedAt.toUtc().toIso8601String()}')
      ..writeln('');
    for (final c in checks) {
      final tag = switch (c.severity) {
        DiagnosticSeverity.pass => 'PASS',
        DiagnosticSeverity.warn => 'WARN',
        DiagnosticSeverity.fail => 'FAIL',
      };
      final detail = _redactSecrets(c.detail);
      buf.writeln('[$tag] ${c.title}: $detail');
      if (c.remediation.isNotEmpty) {
        buf.writeln('       -> ${_redactSecrets(c.remediation)}');
      }
    }
    return buf.toString().trimRight();
  }

  static String _redactSecrets(String input) {
    return input
        .replaceAllMapped(
          RegExp(
            r'(token|manifest_secret|authorization)=[^&\s]+',
            caseSensitive: false,
          ),
          (m) => '${m.group(1)}=<redacted>',
        )
        .replaceAllMapped(
          RegExp(r'Bearer\s+[A-Za-z0-9._~+/-]+=*', caseSensitive: false),
          (_) => 'Bearer <redacted>',
        );
  }
}

bool _isSuspectSinkholeAddress(InternetAddress addr) {
  if (addr.isLoopback) return true;
  final raw = addr.rawAddress;
  if (addr.type == InternetAddressType.IPv4 && raw.length == 4) {
    // 0.0.0.0, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 are bogus for public gateways.
    return raw[0] == 0 ||
        raw[0] == 127 ||
        raw[0] >= 224 ||
        (raw[0] == 169 && raw[1] == 254);
  }
  if (addr.type == InternetAddressType.IPv6 && raw.length == 16) {
    final isZero = raw.every((b) => b == 0);
    return isZero || raw[0] == 0xff;
  }
  return false;
}

typedef DnsLookupFn = Future<List<InternetAddress>> Function(String host);

class NetworkDiagnosticsRunner {
  const NetworkDiagnosticsRunner({
    this.dnsLookup = _defaultDnsLookup,
  });

  final DnsLookupFn dnsLookup;

  static Future<List<InternetAddress>> _defaultDnsLookup(String host) {
    return InternetAddress.lookup(host).timeout(const Duration(seconds: 3));
  }

  Future<DiagnosticReport> run({
    required PortaSnapshot snapshot,
    required PortaStrings strings,
    required GatewayProber prober,
  }) async {
    final checks = <DiagnosticCheck>[];
    final profile = snapshot.activeProfile ?? snapshot.selectedProfile;

    // 1. Profile configuration.
    if (profile == null) {
      checks.add(
        DiagnosticCheck(
          title: strings.t('Profile configuration', '配置文件'),
          detail: strings.t(
            'No VPN profile is configured yet.',
            '尚未添加任何 VPN 配置。',
          ),
          severity: DiagnosticSeverity.fail,
          remediation: strings.t(
            'Add a profile via porta:// link, QR code, or manual gateway URL.',
            '请通过 porta:// 链接、二维码或手动输入网关地址添加配置。',
          ),
        ),
      );
    } else {
      final totalGateways = (profile.serverUrl.isNotEmpty ? 1 : 0) +
          profile.backupServers.length;
      checks.add(
        DiagnosticCheck(
          title: strings.t('Profile configuration', '配置文件'),
          detail: strings.t(
            '${profile.name} · $totalGateways gateway(s), ${profile.manifestSources.length} manifest(s), transport=${profile.transport.toUpperCase()}',
            '${profile.name} · $totalGateways 个网关，${profile.manifestSources.length} 个清单源，协议=${profile.transport.toUpperCase()}',
          ),
          severity: DiagnosticSeverity.pass,
        ),
      );
    }

    // 2. Tunnel & lease status.
    if (snapshot.connected) {
      final exitHost = snapshot.connectedServer
          .replaceFirst(RegExp(r'^https?://'), '')
          .replaceAll(RegExp(r'/$'), '');
      final parts = <String>[
        if (snapshot.transport.isNotEmpty) snapshot.transport.toUpperCase(),
        if (exitHost.isNotEmpty) exitHost,
        if (snapshot.address.isNotEmpty) snapshot.address,
        if (snapshot.mtu > 0) 'MTU ${snapshot.mtu}',
      ];
      checks.add(
        DiagnosticCheck(
          title: strings.t('Tunnel session', '隧道状态'),
          detail: parts.isEmpty
              ? strings.t('Connected', '已连接')
              : parts.join(' · '),
          severity: DiagnosticSeverity.pass,
        ),
      );
    } else if (snapshot.running) {
      checks.add(
        DiagnosticCheck(
          title: strings.t('Tunnel session', '隧道状态'),
          detail: snapshot.detail.isNotEmpty ? snapshot.detail : snapshot.status,
          severity: DiagnosticSeverity.warn,
          remediation: strings.t(
            'If connecting takes >15s, try switching transport to Auto or Prefer H2, or enable Aggressive DPI evasion.',
            '若连接超过 15 秒，请尝试将传输协议设为自动/优先 H2，或开启强力抗干扰模式。',
          ),
        ),
      );
    } else {
      checks.add(
        DiagnosticCheck(
          title: strings.t('Tunnel session', '隧道状态'),
          detail: strings.t('Disconnected', '未连接'),
          severity: DiagnosticSeverity.warn,
        ),
      );
    }

    // 3. Gateway TCP reachability & RTT.
    final probeUrls = <String>[
      if (snapshot.connectedServer.isNotEmpty) snapshot.connectedServer,
      if (profile != null && profile.serverUrl.isNotEmpty) profile.serverUrl,
      if (profile != null) ...profile.backupServers,
    ];
    if (probeUrls.isNotEmpty) {
      final results = await prober.probeAll(probeUrls);
      final reachable = results.values.where((r) => r.reachable).toList();
      if (reachable.isEmpty) {
        checks.add(
          DiagnosticCheck(
            title: strings.t('Gateway reachability', '网关连通性'),
            detail: strings.t(
              '0 of ${results.length} gateway(s) answered TCP handshake.',
              '共 ${results.length} 个网关，全部 TCP 握手超时或被拒。',
            ),
            severity: DiagnosticSeverity.fail,
            remediation: strings.t(
              'Check Wi-Fi/cellular captive portal sign-in, firewall rules, or switch to a relay/WebSocket gateway.',
              '请检查当前网络是否需要网页认证、防火墙是否放行 443 端口，或切换备用/中继节点。',
            ),
          ),
        );
      } else {
        reachable.sort(
          (a, b) => (a.latencyMs ?? 99999).compareTo(b.latencyMs ?? 99999),
        );
        final best = reachable.first;
        final bestRegion = inferGatewayRegion(best.url);
        final regionTag =
            bestRegion != null ? ' [${bestRegion.code}]' : '';
        final isSlow = (best.latencyMs ?? 0) >= 350;
        checks.add(
          DiagnosticCheck(
            title: strings.t('Gateway reachability', '网关连通性'),
            detail: strings.t(
              '${reachable.length}/${results.length} reachable · fastest ${best.host}$regionTag (${best.latencyMs} ms)',
              '${reachable.length}/${results.length} 可达 · 最快 ${best.host}$regionTag (${best.latencyMs} ms)',
            ),
            severity:
                isSlow ? DiagnosticSeverity.warn : DiagnosticSeverity.pass,
            remediation: isSlow
                ? strings.t(
                    'High latency detected; open Exits to prefer a closer region.',
                    '当前延迟较高，可在“节点”面板中优先选择更近的地区节点。',
                  )
                : '',
          ),
        );
      }
    }

    // 4. DNS resolution & sinkhole/poisoning check.
    final dnsTarget = (profile != null && profile.serverUrl.isNotEmpty)
        ? (Uri.tryParse(profile.serverUrl)?.host ?? 'example.com')
        : 'example.com';
    final dnsHost = dnsTarget.isNotEmpty ? dnsTarget : 'example.com';
    try {
      final addrs = await dnsLookup(dnsHost);
      final isLocalTarget = dnsHost == 'localhost' ||
          dnsHost.endsWith('.local') ||
          dnsHost.endsWith('.internal');
      final hasPoisoned =
          !isLocalTarget && addrs.any(_isSuspectSinkholeAddress);
      final v4Count =
          addrs.where((a) => a.type == InternetAddressType.IPv4).length;
      final v6Count =
          addrs.where((a) => a.type == InternetAddressType.IPv6).length;
      checks.add(
        DiagnosticCheck(
          title: strings.t('DNS resolution', 'DNS 解析'),
          detail: hasPoisoned
              ? strings.t(
                  'Suspect bogon/sinkhole DNS answer for $dnsHost ($v4Count IPv4, $v6Count IPv6).',
                  '检测到 $dnsHost 返回疑似污染/黑洞地址（IPv4 $v4Count 条，IPv6 $v6Count 条）。',
                )
              : strings.t(
                  'Resolved $dnsHost ($v4Count IPv4, $v6Count IPv6)',
                  '成功解析 $dnsHost（IPv4 $v4Count 条，IPv6 $v6Count 条）',
                ),
          severity: hasPoisoned
              ? DiagnosticSeverity.warn
              : (addrs.isNotEmpty
                  ? DiagnosticSeverity.pass
                  : DiagnosticSeverity.warn),
          remediation: hasPoisoned
              ? strings.t(
                  'System DNS appears poisoned; Porta encrypted DoH rescue or a numeric entry relay is recommended.',
                  '本机系统 DNS 疑似被污染，建议启用 Porta 加密 DoH 救援或配置纯 IP 中转入口。',
                )
              : '',
        ),
      );
    } catch (_) {
      checks.add(
        DiagnosticCheck(
          title: strings.t('DNS resolution', 'DNS 解析'),
          detail: strings.t(
            'System DNS lookup failed for $dnsHost.',
            '系统 DNS 解析 $dnsHost 失败。',
          ),
          severity: DiagnosticSeverity.fail,
          remediation: strings.t(
            'Check local network connectivity or ensure DoH is enabled in your profile.',
            '请检查本机网络连接，或确认配置已启用加密 DNS (DoH)。',
          ),
        ),
      );
    }

    // 5. Evasion & ECH telemetry.
    final tel = snapshot.evasionTelemetry;
    if (tel != null && tel.hasActivity) {
      checks.add(
        DiagnosticCheck(
          title: strings.t('DPI evasion & ECH', '抗干扰与 ECH'),
          detail: strings.t(
            'Evaded=${tel.totalEvadedHandshakes}, Auto-escalations=${tel.totalAutoEscalations}, ECH=${tel.echHandshakes}',
            '已绕过=${tel.totalEvadedHandshakes}，自动升级=${tel.totalAutoEscalations}，ECH=${tel.echHandshakes}',
          ),
          severity: tel.totalAutoEscalations > 0
              ? DiagnosticSeverity.warn
              : DiagnosticSeverity.pass,
        ),
      );
    } else {
      checks.add(
        DiagnosticCheck(
          title: strings.t('DPI evasion & ECH', '抗干扰与 ECH'),
          detail: strings.t(
            'Standard browser mimicry active (no DPI escalation triggered).',
            '标准浏览器拟态正常（未触发 DPI 升级）。',
          ),
          severity: DiagnosticSeverity.pass,
        ),
      );
    }

    // 6. Leak protection & recovery state.
    if (snapshot.recoveryAvailable || snapshot.signInSuggested) {
      checks.add(
        DiagnosticCheck(
          title: strings.t('Network protection', '防泄漏与网络恢复'),
          detail: snapshot.signInSuggested
              ? strings.t(
                  'Captive Wi-Fi sign-in portal detected.',
                  '检测到公共 Wi-Fi 登录认证页面。',
                )
              : strings.t(
                  'Retained fail-closed network routes are active.',
                  '检测到保留的防泄漏网络状态。',
                ),
          severity: DiagnosticSeverity.warn,
          remediation: snapshot.signInSuggested
              ? strings.t(
                  'Tap Pause for Sign-In, finish Wi-Fi login, and Porta will reconnect.',
                  '请点击“暂停以登录 Wi-Fi”，完成网页登录后 Porta 将自动重连。',
                )
              : strings.t(
                  'Tap Restore Network if you want to return to normal non-VPN networking.',
                  '如需恢复普通直连网络，请点击“恢复网络”。',
                ),
        ),
      );
    } else {
      checks.add(
        DiagnosticCheck(
          title: strings.t('Network protection', '防泄漏与网络恢复'),
          detail: strings.t('Clean (no stuck recovery routes).', '正常（无残留网络配置）。'),
          severity: DiagnosticSeverity.pass,
        ),
      );
    }

    return DiagnosticReport(
      generatedAt: DateTime.now(),
      platform: snapshot.platform,
      version: snapshot.version,
      checks: checks,
    );
  }
}
