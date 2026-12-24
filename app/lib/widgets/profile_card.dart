import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../theme/porta_theme.dart';

/// Uniform rounded profile card matching the Android design (no curved left-edge arc).
class ProfileCard extends StatelessWidget {
  const ProfileCard({
    super.key,
    required this.profile,
    required this.strings,
    this.isConnected = true,
    this.activeStatusLabel,
    this.probeResult,
    this.onManageExits,
    this.onShare,
    this.onDuplicate,
    required this.onSelect,
    required this.onConnect,
    required this.onEdit,
    required this.onDelete,
  });

  final PortaProfile profile;
  final PortaStrings strings;
  final bool isConnected;
  final String? activeStatusLabel;
  final GatewayProbeResult? probeResult;
  final VoidCallback? onManageExits;
  final VoidCallback? onShare;
  final VoidCallback? onDuplicate;
  final VoidCallback onSelect;
  final VoidCallback onConnect;
  final VoidCallback onEdit;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final isHighlighted = profile.active || profile.selected;
    final borderColor = profile.active
        ? palette.accent
        : profile.selected
            ? palette.accent.withValues(alpha: 0.55)
            : palette.border;

    return RepaintBoundary(
      child: Material(
      color: isHighlighted ? palette.surfaceElevated : palette.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: borderColor, width: profile.active ? 1.6 : 1.2),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(16),
        onTap: onSelect,
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Container(
                    width: 10,
                    height: 10,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: profile.active
                          ? palette.accent
                          : profile.selected
                              ? palette.info
                              : palette.borderStrong,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          profile.name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 15,
                            fontWeight: FontWeight.w600,
                            color: palette.textPrimary,
                          ),
                        ),
                        if (profile.displayEndpoint.isNotEmpty)
                          Text(
                            profile.displayEndpoint,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              color: palette.textMuted,
                            ),
                          ),
                      ],
                    ),
                  ),
                  if (onShare != null)
                    IconButton(
                      tooltip: strings.t('Share profile', '分享配置'),
                      onPressed: onShare,
                      icon: Icon(Icons.share_rounded, size: 17, color: palette.textSecondary),
                      visualDensity: VisualDensity.compact,
                    ),
                  if (onDuplicate != null)
                    IconButton(
                      tooltip: strings.t('Duplicate profile', '复制配置'),
                      onPressed: onDuplicate,
                      icon: Icon(Icons.copy_all_rounded, size: 17, color: palette.textSecondary),
                      visualDensity: VisualDensity.compact,
                    ),
                  IconButton(
                    tooltip: strings.editProfile,
                    onPressed: onEdit,
                    icon: Icon(Icons.tune_rounded, size: 18, color: palette.textSecondary),
                    visualDensity: VisualDensity.compact,
                  ),
                  IconButton(
                    tooltip: strings.deleteProfile,
                    onPressed: onDelete,
                    icon: Icon(Icons.delete_outline_rounded, size: 18, color: palette.textMuted),
                    visualDensity: VisualDensity.compact,
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Row(
                children: <Widget>[
                  Expanded(
                    child: Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: <Widget>[
                        _Tag(
                          label: profile.transport.toUpperCase(),
                          color: palette.textSecondary,
                          palette: palette,
                        ),
                        if (profile.isFleetProfile)
                          _Tag(
                            label: strings.fleetAuto,
                            color: palette.info,
                            palette: palette,
                          ),
                        if (profile.bypassChina)
                          _Tag(
                            label: strings.chinaDirect,
                            color: palette.warning,
                            palette: palette,
                          ),
                        if (profile.excludeRoutes.isNotEmpty ||
                            profile.excludeDomains.isNotEmpty)
                          _Tag(
                            label:
                                'SPLIT(${profile.excludeRoutes.length + profile.excludeDomains.length})',
                            color: palette.warning,
                            palette: palette,
                          ),
                        if (profile.evasion == 'aggressive' || profile.evasion == 'custom')
                          _Tag(
                            label: 'DPI+',
                            color: palette.accent,
                            palette: palette,
                          ),
                        if (profile.tlsEch == 'require' ||
                            (profile.echConfig.isNotEmpty && profile.tlsEch != 'off'))
                          _Tag(
                            label: strings.echBadge,
                            color: palette.info,
                            palette: palette,
                          ),
                        if (profile.allowLan)
                          _Tag(label: 'LAN', color: palette.textMuted, palette: palette),
                        if (profile.localProxy.isNotEmpty)
                          _Tag(
                            label: 'PROXY ${profile.localProxy}',
                            color: palette.info,
                            palette: palette,
                          ),
                        if (profile.appMode != 'all' && profile.apps.isNotEmpty)
                          _Tag(
                            label: profile.appMode == 'only'
                                ? 'APPS(${profile.apps.length})'
                                : 'BYPASS(${profile.apps.length})',
                            color: palette.info,
                            palette: palette,
                          ),
                        if (profile.connectAtLogin)
                          _Tag(label: 'AUTO', color: palette.accent, palette: palette),
                        if (probeResult != null)
                          _Tag(
                            label: probeResult!.reachable && probeResult!.latencyMs != null
                                ? '${probeResult!.latencyMs} ms'
                                : strings.unreachable,
                            color: !probeResult!.reachable
                                ? palette.danger
                                : (probeResult!.latencyMs ?? 999) < 100
                                    ? palette.accent
                                    : palette.warning,
                            palette: palette,
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  if (profile.backupServers.isNotEmpty && onManageExits != null)
                    TextButton(
                      onPressed: onManageExits,
                      style: TextButton.styleFrom(
                        foregroundColor: palette.info,
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                        minimumSize: Size.zero,
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      ),
                      child: Text(
                        strings.exitNodes,
                        style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
                      ),
                    ),
                  if (!profile.active)
                    TextButton(
                      onPressed: onConnect,
                      style: TextButton.styleFrom(
                        foregroundColor: palette.accent,
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                        minimumSize: Size.zero,
                        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      ),
                      child: Text(
                        strings.connect,
                        style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                      ),
                    )
                  else
                    ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 148),
                      child: Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                        decoration: BoxDecoration(
                          color: isConnected
                              ? palette.accentSoft
                              : palette.warning.withValues(alpha: 0.16),
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          isConnected
                              ? strings.connected
                              : (activeStatusLabel?.isNotEmpty == true
                                  ? activeStatusLabel!
                                  : strings.connecting),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w600,
                            color: isConnected ? palette.accent : palette.warning,
                          ),
                        ),
                      ),
                    ),
                ],
              ),
            ],
          ),
        ),
      ),
      ),
    );
  }
}

class _Tag extends StatelessWidget {
  const _Tag({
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
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2.5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: palette.isDark ? 0.14 : 0.10),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 10.5,
          fontWeight: FontWeight.w600,
          color: color,
        ),
      ),
    );
  }
}
