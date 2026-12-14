import '../l10n/strings.dart';
import '../models/porta_models.dart';

enum PortaNoticeKind {
  quotaWarning,
  quotaExhausted,
  expirySoon,
  transportFallback,
  gatewayMigrated,
}

class PortaNotice {
  const PortaNotice({
    required this.kind,
    required this.title,
    required this.body,
    required this.isWarning,
  });

  final PortaNoticeKind kind;
  final String title;
  final String body;
  final bool isWarning;
}

/// Evaluates consecutive [PortaSnapshot] transitions and emits deduplicated,
/// human-friendly bilingual alerts for quota thresholds (80% / 100%), upcoming
/// account expiry (<7 days), automatic UDP-to-TCP fallback, and seamless
/// gateway failover/drain migrations.
class PortaNotificationTracker {
  bool _warnedQuota80 = false;
  bool _warnedQuota100 = false;
  bool _warnedExpirySoon = false;
  String _lastTransport = '';
  String _lastConnectedServer = '';
  bool _wasConnected = false;

  void resetSessionTracking() {
    _lastTransport = '';
    _lastConnectedServer = '';
    _wasConnected = false;
  }

  List<PortaNotice> evaluate(PortaSnapshot next, PortaStrings strings) {
    final emitted = <PortaNotice>[];

    // 1. Monthly quota alerts (80% warning, 100% / quota-exceeded exhaustion).
    final double? ratio = (next.quotaBytes > 0 && next.quotaUsedBytes != null)
        ? next.quotaUsedBytes! / next.quotaBytes
        : null;
    final exhausted =
        next.accountDenial == 'quota-exceeded' || (ratio != null && ratio >= 1.0);
    if (exhausted) {
      if (!_warnedQuota100) {
        _warnedQuota100 = true;
        _warnedQuota80 = true;
        emitted.add(
          PortaNotice(
            kind: PortaNoticeKind.quotaExhausted,
            title: strings.t('Monthly quota reached', '本月流量配额已耗尽'),
            body: strings.t(
              'Your monthly data allowance has been used up. Open the Portal to review usage or contact your administrator.',
              '您本月的流量配额已用完，可前往下载门户查看明细或联系管理员重置。',
            ),
            isWarning: true,
          ),
        );
      }
    } else if (ratio != null && ratio >= 0.8) {
      if (!_warnedQuota80) {
        _warnedQuota80 = true;
        final pct = (ratio * 100).round().clamp(80, 99);
        emitted.add(
          PortaNotice(
            kind: PortaNoticeKind.quotaWarning,
            title: strings.t('Quota usage at $pct%', '月流量已使用 $pct%'),
            body: strings.t(
              'Used ${formatBytes(next.quotaUsedBytes ?? 0)} of ${formatBytes(next.quotaBytes)} this month.',
              '本月已用 ${formatBytes(next.quotaUsedBytes ?? 0)} / ${formatBytes(next.quotaBytes)}。',
            ),
            isWarning: true,
          ),
        );
      }
    } else if (ratio != null && ratio < 0.75) {
      _warnedQuota80 = false;
      _warnedQuota100 = false;
    }

    // 2. Upcoming account expiry within 7 days.
    if (next.accountExpiresAt > 0) {
      final expiry = DateTime.fromMillisecondsSinceEpoch(
        next.accountExpiresAt * 1000,
        isUtc: true,
      );
      final remaining = expiry.difference(DateTime.now().toUtc());
      if (remaining > Duration.zero && remaining.inDays <= 7) {
        if (!_warnedExpirySoon) {
          _warnedExpirySoon = true;
          final days = remaining.inDays.clamp(1, 7);
          emitted.add(
            PortaNotice(
              kind: PortaNoticeKind.expirySoon,
              title: strings.t('Account expiring soon', '账户即将到期'),
              body: strings.t(
                'Your Porta access expires in $days day${days == 1 ? '' : 's'}.',
                '您的 Porta 访问权限将在 $days 天后到期。',
              ),
              isWarning: true,
            ),
          );
        }
      } else if (remaining.inDays > 7) {
        _warnedExpirySoon = false;
      }
    }

    // 3. Automatic transport fallback (H3 -> H2 / WS) and seamless exit migration.
    if (next.connected) {
      final transport = next.transport.trim().toLowerCase();
      final server = next.connectedServer.trim();
      if (_wasConnected &&
          _lastTransport == 'h3' &&
          (transport == 'h2' || transport == 'ws')) {
        final modeLabel = transport == 'ws' ? 'WebSocket' : 'HTTP/2 TCP';
        emitted.add(
          PortaNotice(
            kind: PortaNoticeKind.transportFallback,
            title: strings.t('Switched to $modeLabel', '已自动切换至 $modeLabel'),
            body: strings.t(
              'UDP traffic appeared restricted on this network; Porta switched to $modeLabel automatically to keep your tunnel stable.',
              '当前网络可能限制或丢弃 UDP 流量，Porta 已自动降级至 $modeLabel 以保持连接稳定。',
            ),
            isWarning: false,
          ),
        );
      }
      if (_wasConnected &&
          _lastConnectedServer.isNotEmpty &&
          server.isNotEmpty &&
          server != _lastConnectedServer) {
        final region = inferGatewayRegion(server);
        final host = server
            .replaceFirst(RegExp(r'^https?://'), '')
            .replaceAll(RegExp(r'/$'), '');
        final exitLabel = region != null ? '${region.code} · $host' : host;
        emitted.add(
          PortaNotice(
            kind: PortaNoticeKind.gatewayMigrated,
            title: strings.t('Switched exit gateway', '已自动切换出口节点'),
            body: strings.t(
              'Now routing securely through $exitLabel.',
              '当前已无缝切换至出口节点 $exitLabel。',
            ),
            isWarning: false,
          ),
        );
      }
      _wasConnected = true;
      if (transport.isNotEmpty) _lastTransport = transport;
      if (server.isNotEmpty) _lastConnectedServer = server;
    } else if (!next.running) {
      resetSessionTracking();
    }

    return emitted;
  }
}
