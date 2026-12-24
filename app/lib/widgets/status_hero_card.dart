import 'package:flutter/foundation.dart' show ValueListenable;
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../theme/porta_theme.dart';

class StatusHeroCard extends StatelessWidget {
  const StatusHeroCard({
    super.key,
    required this.snapshot,
    required this.strings,
    required this.sessionDuration,
    required this.busy,
    this.clockTick,
    this.sessionDurationBuilder,
    this.activeExitProbe,
    this.onToggleBypassChina,
    this.onFastestExit,
    this.onCopyProxyEnv,
    this.onOpenAccount,
    this.onOpenCaptivePortal,
    required this.onToggleConnect,
    required this.onRestoreNetwork,
    required this.onSignInNetwork,
    required this.onAddProfile,
  });

  final PortaSnapshot snapshot;
  final PortaStrings strings;
  final Duration? sessionDuration;
  final bool busy;
  final ValueListenable<int>? clockTick;
  final Duration? Function()? sessionDurationBuilder;
  final GatewayProbeResult? activeExitProbe;
  final VoidCallback? onToggleBypassChina;
  final VoidCallback? onFastestExit;
  final VoidCallback? onCopyProxyEnv;
  final VoidCallback? onOpenAccount;
  final VoidCallback? onOpenCaptivePortal;
  final VoidCallback onToggleConnect;
  final VoidCallback onRestoreNetwork;
  final VoidCallback onSignInNetwork;
  final VoidCallback onAddProfile;

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final toneColor = palette.toneColor(snapshot.tone);
    final profile = snapshot.activeProfile ?? snapshot.selectedProfile;
    final hasProfile = profile != null;

    final borderColor = snapshot.connected
        ? palette.accent.withValues(alpha: 0.55)
        : snapshot.tone == PortaTone.danger
            ? palette.danger.withValues(alpha: 0.5)
            : snapshot.tone == PortaTone.warning
                ? palette.warning.withValues(alpha: 0.5)
                : palette.border;

    final pills = _buildMetadataPills(profile, palette);
    final (:headline, :detail) = _resolveStatusText(
      snapshot.status,
      snapshot.detail,
      snapshot.tone,
    );
    final isAlertDetail = detail.isNotEmpty &&
        (snapshot.tone == PortaTone.danger || snapshot.tone == PortaTone.warning);

    return Container(
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: borderColor, width: 1.25),
      ),
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              _StatusDot(color: toneColor, pulse: snapshot.connected || snapshot.running),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  strings.statusLabel(headline),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 20,
                    fontWeight: FontWeight.w700,
                    color: palette.textPrimary,
                    letterSpacing: -0.3,
                  ),
                ),
              ),
              if (activeExitProbe != null &&
                  activeExitProbe!.reachable &&
                  activeExitProbe!.latencyMs != null) ...<Widget>[
                _CompactBadge(
                  icon: Icons.speed_rounded,
                  label: '${activeExitProbe!.latencyMs} ms',
                  color: (activeExitProbe!.latencyMs ?? 999) < 100
                      ? palette.accent
                      : palette.warning,
                  palette: palette,
                ),
                const SizedBox(width: 6),
              ],
              if (clockTick != null && sessionDurationBuilder != null)
                ValueListenableBuilder<int>(
                  valueListenable: clockTick!,
                  builder: (_, _, _) {
                    final dur = sessionDurationBuilder!();
                    if (dur == null) return const SizedBox.shrink();
                    return _CompactBadge(
                      icon: Icons.schedule_rounded,
                      label: formatDuration(dur),
                      color: palette.accent,
                      palette: palette,
                    );
                  },
                )
              else if (sessionDuration != null)
                _CompactBadge(
                  icon: Icons.schedule_rounded,
                  label: formatDuration(sessionDuration!),
                  color: palette.accent,
                  palette: palette,
                ),
            ],
          ),
          if (detail.isNotEmpty) ...<Widget>[
            const SizedBox(height: 8),
            if (isAlertDetail)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
                decoration: BoxDecoration(
                  color: toneColor.withValues(alpha: 0.1),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: toneColor.withValues(alpha: 0.35)),
                ),
                child: Text(
                  detail,
                  maxLines: 4,
                  overflow: TextOverflow.ellipsis,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 12.5,
                    color: palette.textPrimary,
                    height: 1.4,
                  ),
                ),
              )
            else
              Text(
                detail,
                maxLines: 4,
                overflow: TextOverflow.ellipsis,
                softWrap: true,
                style: TextStyle(
                  fontSize: 13,
                  color: palette.textSecondary,
                  height: 1.35,
                ),
              ),
          ],
          if (profile != null) ...<Widget>[
            const SizedBox(height: 12),
            Row(
              children: <Widget>[
                Icon(Icons.public_rounded, size: 15, color: palette.textMuted),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    profile.displayEndpoint.isNotEmpty
                        ? '${profile.name} · ${profile.displayEndpoint}'
                        : profile.name,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w500,
                      color: palette.textMuted,
                    ),
                  ),
                ),
              ],
            ),
          ],
          if (pills.isNotEmpty) ...<Widget>[
            const SizedBox(height: 12),
            Wrap(spacing: 6, runSpacing: 6, children: pills),
          ],
          if (profile != null &&
              (onToggleBypassChina != null ||
                  onFastestExit != null ||
                  onCopyProxyEnv != null ||
                  onOpenAccount != null)) ...<Widget>[
            const SizedBox(height: 10),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: <Widget>[
                if (onToggleBypassChina != null)
                  ActionChip(
                    avatar: Icon(
                      profile.bypassChina
                          ? Icons.alt_route_rounded
                          : Icons.public_rounded,
                      size: 15,
                      color: profile.bypassChina
                          ? palette.warning
                          : palette.accent,
                    ),
                    label: Text(
                      profile.bypassChina
                          ? strings.t('China Direct', '大陆直连')
                          : strings.t('Global Mode', '全局代理'),
                      style: const TextStyle(fontSize: 11.5),
                    ),
                    onPressed: busy ? null : onToggleBypassChina,
                    visualDensity: VisualDensity.compact,
                  ),
                if (onFastestExit != null && profile.backupServers.isNotEmpty)
                  ActionChip(
                    avatar: Icon(
                      Icons.flash_on_rounded,
                      size: 15,
                      color: palette.accent,
                    ),
                    label: Text(
                      strings.t('Fastest Exit', '最快节点'),
                      style: const TextStyle(fontSize: 11.5),
                    ),
                    onPressed: busy ? null : onFastestExit,
                    visualDensity: VisualDensity.compact,
                  ),
                if (onCopyProxyEnv != null && profile.localProxy.isNotEmpty)
                  ActionChip(
                    avatar: Icon(
                      Icons.terminal_rounded,
                      size: 15,
                      color: palette.info,
                    ),
                    label: Text(
                      strings.t('Copy Proxy Env', '复制代理命令'),
                      style: const TextStyle(fontSize: 11.5),
                    ),
                    onPressed: onCopyProxyEnv,
                    visualDensity: VisualDensity.compact,
                  ),
                if (onOpenAccount != null)
                  ActionChip(
                    avatar: Icon(
                      Icons.manage_accounts_rounded,
                      size: 15,
                      color: snapshot.accountDenial == 'device-limit'
                          ? palette.danger
                          : palette.textSecondary,
                    ),
                    label: Text(
                      snapshot.accountDenial == 'device-limit'
                          ? strings.t('Manage Devices', '管理设备槽位')
                          : strings.t('Account', '账户与设备'),
                      style: const TextStyle(fontSize: 11.5),
                    ),
                    onPressed: onOpenAccount,
                    visualDensity: VisualDensity.compact,
                  ),
              ],
            ),
          ],
          if (_hasAccountInfo) ...<Widget>[
            const SizedBox(height: 14),
            _AccountSummary(snapshot: snapshot, strings: strings, palette: palette),
          ],
          const SizedBox(height: 18),
          SizedBox(
            width: double.infinity,
            height: 48,
            child: _buildPrimaryButton(palette, hasProfile),
          ),
          if (_showSecondaryActions) ...<Widget>[
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                if (snapshot.signInSuggested || snapshot.isSigningIn)
                  OutlinedButton.icon(
                    onPressed: busy ? null : onSignInNetwork,
                    icon: const Icon(Icons.wifi_find_rounded, size: 16),
                    label: clockTick != null
                        ? ValueListenableBuilder<int>(
                            valueListenable: clockTick!,
                            builder: (_, _, _) => Text(_signInButtonLabel()),
                          )
                        : Text(_signInButtonLabel()),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: palette.warning,
                      side: BorderSide(color: palette.warning.withValues(alpha: 0.5)),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                if ((snapshot.signInSuggested || snapshot.isSigningIn) &&
                    onOpenCaptivePortal != null)
                  OutlinedButton.icon(
                    onPressed: onOpenCaptivePortal,
                    icon: const Icon(Icons.open_in_browser_rounded, size: 16),
                    label: Text(strings.t('Open Wi-Fi Login', '打开 Wi-Fi 登录页')),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: palette.info,
                      side: BorderSide(color: palette.info.withValues(alpha: 0.5)),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                if (snapshot.recoveryAvailable)
                  OutlinedButton.icon(
                    onPressed: busy || snapshot.restoring ? null : onRestoreNetwork,
                    icon: const Icon(Icons.healing_rounded, size: 16),
                    label: Text(strings.restoreNetwork),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: palette.info,
                      side: BorderSide(color: palette.info.withValues(alpha: 0.5)),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  bool get _showSecondaryActions =>
      snapshot.recoveryAvailable ||
      snapshot.signInSuggested ||
      snapshot.isSigningIn;

  bool get _hasAccountInfo =>
      snapshot.quotaBytes > 0 ||
      snapshot.rateLimitKbps > 0 ||
      snapshot.accountExpiresAt > 0;

  static String splitStatusHeadline(String rawStatus, PortaTone tone) =>
      _resolveStatusText(rawStatus, '', tone).headline;

  static ({String headline, String detail}) _resolveStatusText(
    String rawStatus,
    String rawDetail,
    PortaTone tone,
  ) {
    final status = rawStatus.trim();
    final detail = rawDetail.trim();
    if (detail.isNotEmpty) {
      return (headline: status, detail: detail);
    }
    final colonIdx = status.indexOf(': ');
    if (colonIdx > 0 && colonIdx <= 40) {
      return (
        headline: status.substring(0, colonIdx).trim(),
        detail: status.substring(colonIdx + 2).trim(),
      );
    }
    final semiIdx = status.indexOf('; ');
    if (semiIdx > 0 && semiIdx <= 40) {
      return (
        headline: status.substring(0, semiIdx).trim(),
        detail: status.substring(semiIdx + 2).trim(),
      );
    }
    if (status.length > 44) {
      return (
        headline: tone == PortaTone.danger ? 'Connection error' : 'Status',
        detail: status,
      );
    }
    return (headline: status, detail: '');
  }

  String _signInButtonLabel() {
    final rem = snapshot.signInRemaining;
    if (rem != null && rem.inSeconds > 0) {
      return '${strings.signInNetwork} (${formatDuration(rem)})';
    }
    return strings.pauseForSignIn;
  }

  Widget _buildPrimaryButton(PortaPalette palette, bool hasProfile) {
    if (!hasProfile) {
      return FilledButton.icon(
        onPressed: onAddProfile,
        icon: const Icon(Icons.add_rounded, size: 18),
        label: Text(
          strings.addProfile,
          style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 15),
        ),
        style: FilledButton.styleFrom(
          backgroundColor: palette.accent,
          foregroundColor: Colors.white,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
        ),
      );
    }

    final isStop = snapshot.connected || snapshot.running;
    final isWorking =
        busy || snapshot.disconnecting || (snapshot.running && !snapshot.connected);
    final bgColor = isStop ? palette.danger : palette.accent;
    final label = snapshot.disconnecting
        ? strings.disconnecting
        : isStop
            ? (snapshot.connected ? strings.disconnect : strings.connecting)
            : strings.connect;

    return FilledButton(
      onPressed: (busy ||
              snapshot.disconnecting ||
              snapshot.startupBlocked ||
              snapshot.restoring)
          ? null
          : onToggleConnect,
      style: FilledButton.styleFrom(
        backgroundColor: bgColor,
        foregroundColor: Colors.white,
        disabledBackgroundColor: bgColor.withValues(alpha: 0.45),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: <Widget>[
          if (isWorking)
            const SizedBox(
              width: 16,
              height: 16,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: Colors.white,
              ),
            )
          else
            Icon(
              isStop ? Icons.power_settings_new_rounded : Icons.shield_rounded,
              size: 18,
            ),
          const SizedBox(width: 8),
          Text(
            label,
            style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 15),
          ),
        ],
      ),
    );
  }

  List<Widget> _buildMetadataPills(PortaProfile? profile, PortaPalette palette) {
    final pills = <Widget>[];
    if (snapshot.transport.isNotEmpty) {
      pills.add(
        _MetaPill(
          label: snapshot.transport.toUpperCase(),
          color: palette.accent,
          palette: palette,
        ),
      );
    }
    if (snapshot.address.isNotEmpty) {
      pills.add(
        _MetaPill(
          label: snapshot.address,
          color: palette.info,
          palette: palette,
        ),
      );
    }
    if (snapshot.connected && snapshot.connectedServer.isNotEmpty) {
      final host = snapshot.connectedServer
          .replaceFirst(RegExp(r'^https?://'), '')
          .replaceAll(RegExp(r'/$'), '');
      if (host.isNotEmpty) {
        final region = inferGatewayRegion(snapshot.connectedServer);
        pills.add(
          _MetaPill(
            label: region != null ? '${region.code} · $host' : host,
            color: palette.accent,
            palette: palette,
          ),
        );
      }
    }
    if (snapshot.mtu > 0) {
      pills.add(
        _MetaPill(
          label: 'MTU ${snapshot.mtu}',
          color: palette.textSecondary,
          palette: palette,
        ),
      );
    }
    if (profile != null && profile.isFleetProfile) {
      pills.add(
        _MetaPill(
          label: strings.fleetAuto,
          color: palette.info,
          palette: palette,
        ),
      );
    }
    if (profile != null && profile.bypassChina && onToggleBypassChina == null) {
      pills.add(
        _MetaPill(
          label: strings.chinaDirect,
          color: palette.warning,
          palette: palette,
        ),
      );
    }
    if (profile != null && profile.evasion == 'aggressive') {
      pills.add(
        _MetaPill(
          label: strings.dpiAggressiveBadge,
          color: palette.accent,
          palette: palette,
        ),
      );
    } else if (profile != null && profile.evasion == 'custom') {
      pills.add(
        _MetaPill(
          label: strings.dpiCustomBadge,
          color: palette.accent,
          palette: palette,
        ),
      );
    }
    if (profile != null && profile.tlsEch == 'require') {
      pills.add(
        _MetaPill(
          label: strings.echRequiredBadge,
          color: palette.info,
          palette: palette,
        ),
      );
    } else if (profile != null && profile.echConfig.isNotEmpty && profile.tlsEch != 'off') {
      pills.add(
        _MetaPill(
          label: strings.echBadge,
          color: palette.info,
          palette: palette,
        ),
      );
    }
    final telemetry = snapshot.evasionTelemetry;
    if (telemetry != null && telemetry.hasActivity) {
      if (telemetry.echHandshakes > 0) {
        pills.add(
          _MetaPill(
            label: strings.echActiveBadge(telemetry.echHandshakes),
            color: palette.info,
            palette: palette,
          ),
        );
      }
      if (telemetry.totalEvadedHandshakes > 0) {
        pills.add(
          _MetaPill(
            label: strings.dpiEvadedBadge(telemetry.totalEvadedHandshakes),
            color: palette.accent,
            palette: palette,
          ),
        );
      }
      if (telemetry.totalAutoEscalations > 0) {
        pills.add(
          _MetaPill(
            label: strings.dpiEscalatedBadge(telemetry.totalAutoEscalations),
            color: palette.warning,
            palette: palette,
          ),
        );
      }
    }
    if (snapshot.splitRoutes.isNotEmpty) {
      pills.add(
        _MetaPill(
          label: '${strings.splitTunnel} · ${snapshot.splitRoutes.length}',
          color: palette.info,
          palette: palette,
        ),
      );
    }
    if (snapshot.directPeers.isNotEmpty) {
      pills.add(
        _MetaPill(
          label: '${snapshot.directPeers.length} ${strings.directPeers}',
          color: palette.accent,
          palette: palette,
        ),
      );
    }
    return pills;
  }
}

class _StatusDot extends StatelessWidget {
  const _StatusDot({required this.color, required this.pulse});

  final Color color;
  final bool pulse;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 12,
      height: 12,
      decoration: BoxDecoration(
        color: color,
        shape: BoxShape.circle,
        boxShadow: pulse
            ? <BoxShadow>[
                BoxShadow(
                  color: color.withValues(alpha: 0.45),
                  blurRadius: 8,
                  spreadRadius: 2,
                ),
              ]
            : null,
      ),
    );
  }
}

class _MetaPill extends StatelessWidget {
  const _MetaPill({
    required this.label,
    required this.color,
    required this.palette,
  });

  final String label;
  final Color color;
  final PortaPalette palette;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: palette.isDark ? 0.14 : 0.10),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.28)),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 11.5,
          fontWeight: FontWeight.w600,
          color: color,
        ),
      ),
    );
  }
}

class _CompactBadge extends StatelessWidget {
  const _CompactBadge({
    required this.icon,
    required this.label,
    required this.color,
    required this.palette,
  });

  final IconData icon;
  final String label;
  final Color color;
  final PortaPalette palette;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Icon(icon, size: 13, color: color),
          const SizedBox(width: 4),
          Text(
            label,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              fontFeatures: const <FontFeature>[FontFeature.tabularFigures()],
              color: color,
            ),
          ),
        ],
      ),
    );
  }
}

class _AccountSummary extends StatelessWidget {
  const _AccountSummary({
    required this.snapshot,
    required this.strings,
    required this.palette,
  });

  final PortaSnapshot snapshot;
  final PortaStrings strings;
  final PortaPalette palette;

  @override
  Widget build(BuildContext context) {
    final used = snapshot.quotaUsedBytes ?? 0;
    final total = snapshot.quotaBytes;
    final ratio = total > 0 ? (used / total).clamp(0.0, 1.0) : 0.0;
    final parts = <String>[];
    if (total > 0) {
      parts.add('${strings.quotaLabel}: ${formatBytes(used)} / ${formatBytes(total)}');
    }
    if (snapshot.rateLimitKbps > 0) {
      final mbps = (snapshot.rateLimitKbps / 1000).toStringAsFixed(1);
      parts.add('${strings.speedLimitLabel}: $mbps Mbps');
    }
    if (snapshot.accountExpiresAt > 0) {
      final dt = DateTime.fromMillisecondsSinceEpoch(
        snapshot.accountExpiresAt * 1000,
        isUtc: true,
      ).toLocal();
      final date =
          '${dt.year}-${dt.month.toString().padLeft(2, '0')}-${dt.day.toString().padLeft(2, '0')}';
      parts.add('${strings.expiresLabel}: $date');
    }

    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: palette.surfaceElevated,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: palette.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            parts.join('  ·  '),
            style: TextStyle(fontSize: 12, color: palette.textSecondary),
          ),
          if (total > 0) ...<Widget>[
            const SizedBox(height: 8),
            ClipRRect(
              borderRadius: BorderRadius.circular(999),
              child: LinearProgressIndicator(
                value: ratio,
                minHeight: 5,
                backgroundColor: palette.border,
                color: ratio > 0.9 ? palette.danger : palette.accent,
              ),
            ),
          ],
        ],
      ),
    );
  }
}
