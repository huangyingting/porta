import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../services/porta_controller.dart';
import '../theme/porta_theme.dart';
import '../widgets/activity_log_view.dart';
import '../widgets/profile_card.dart';
import '../widgets/profile_editor_sheet.dart';
import '../widgets/status_hero_card.dart';
import '../widgets/traffic_card.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.controller});

  final PortaController controller;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  int _tabIndex = 0;

  PortaController get _ctrl => widget.controller;

  Future<void> _openEditor({PortaProfile? existing}) async {
    await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (ctx) => ProfileEditorSheet(
        strings: _ctrl.strings,
        supportsConnectAtLogin: _ctrl.backend.supportsConnectAtLogin,
        supportsQrScan: _ctrl.backend.supportsQrScan,
        supportsBrowserFingerprint: _ctrl.backend.supportsBrowserFingerprint,
        onScanQr: _ctrl.scanQrCode,
        onSave: _ctrl.saveProfile,
        getError: () => _ctrl.errorMessage,
        existing: existing,
      ),
    );
  }

  Future<void> _confirmDelete(PortaProfile profile) async {
    final s = _ctrl.strings;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(s.deleteProfile),
        content: Text(
          s.t(
            'Delete profile "${profile.name}"? This removes its saved access token.',
            '确定删除配置“${profile.name}”吗？保存的访问令牌将被移除。',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(s.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            style: FilledButton.styleFrom(
              backgroundColor: PortaPalette.of(ctx).danger,
              foregroundColor: Colors.white,
            ),
            child: Text(s.deleteProfile),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await _ctrl.deleteProfile(profile.id);
    }
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: _ctrl,
      builder: (context, _) {
        final palette = PortaPalette.of(context);
        final s = _ctrl.strings;
        final snap = _ctrl.snapshot;

        return Scaffold(
          appBar: AppBar(
            titleSpacing: 18,
            title: Row(
              children: <Widget>[
                Container(
                  width: 30,
                  height: 30,
                  decoration: BoxDecoration(
                    color: palette.accentSoft,
                    borderRadius: BorderRadius.circular(9),
                    border: Border.all(
                      color: palette.accent.withValues(alpha: 0.45),
                    ),
                  ),
                  child: Icon(
                    Icons.shield_rounded,
                    size: 18,
                    color: palette.accent,
                  ),
                ),
                const SizedBox(width: 10),
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      s.appTitle,
                      style: TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                        color: palette.textPrimary,
                      ),
                    ),
                    Text(
                      s.subtitle,
                      style: TextStyle(fontSize: 11, color: palette.textMuted),
                    ),
                  ],
                ),
              ],
            ),
            actions: <Widget>[
              IconButton(
                tooltip: s.langTooltip,
                onPressed: _ctrl.toggleLocale,
                icon: Text(
                  s.isZh ? 'EN' : '中',
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                    color: palette.textSecondary,
                  ),
                ),
              ),
              IconButton(
                tooltip: s.themeTooltip,
                onPressed: _ctrl.toggleTheme,
                icon: Icon(
                  palette.isDark
                      ? Icons.light_mode_rounded
                      : Icons.dark_mode_rounded,
                  size: 19,
                  color: palette.textSecondary,
                ),
              ),
              IconButton(
                tooltip: s.addProfile,
                onPressed: () => _openEditor(),
                icon: Icon(Icons.add_circle_outline_rounded, color: palette.accent),
              ),
              const SizedBox(width: 6),
            ],
          ),
          body: SafeArea(
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 680),
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(16, 4, 16, 12),
                  child: Column(
                    children: <Widget>[
                      if (_ctrl.errorMessage != null)
                        _ErrorBanner(
                          message: _ctrl.errorMessage!,
                          serviceUnavailable: _ctrl.serviceUnavailable,
                          strings: s,
                          palette: palette,
                          onRetry: _ctrl.refresh,
                          onDismiss: _ctrl.clearError,
                        ),
                      Expanded(
                        child: _buildTabContent(snap, palette),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
          bottomNavigationBar: NavigationBar(
            selectedIndex: _tabIndex,
            backgroundColor: palette.surface,
            indicatorColor: palette.accentSoft,
            height: 64,
            onDestinationSelected: (i) => setState(() => _tabIndex = i),
            destinations: <NavigationDestination>[
              NavigationDestination(
                icon: const Icon(Icons.dashboard_outlined),
                selectedIcon: Icon(Icons.dashboard_rounded, color: palette.accent),
                label: s.navHome,
              ),
              NavigationDestination(
                icon: const Icon(Icons.dns_outlined),
                selectedIcon: Icon(Icons.dns_rounded, color: palette.accent),
                label: s.navProfiles,
              ),
              NavigationDestination(
                icon: const Icon(Icons.receipt_long_outlined),
                selectedIcon: Icon(Icons.receipt_long_rounded, color: palette.accent),
                label: s.navLogs,
              ),
            ],
          ),
        );
      },
    );
  }

  Widget _buildTabContent(PortaSnapshot snap, PortaPalette palette) {
    final s = _ctrl.strings;
    if (_tabIndex == 0) {
      return ListView(
        children: <Widget>[
          StatusHeroCard(
            snapshot: snap,
            strings: s,
            sessionDuration: _ctrl.sessionDuration,
            busy: _ctrl.busy,
            onToggleConnect: _ctrl.togglePrimaryConnection,
            onRestoreNetwork: _ctrl.restoreNetwork,
            onSignInNetwork: _ctrl.signInNetwork,
            onAddProfile: () => _openEditor(),
          ),
          const SizedBox(height: 14),
          TrafficCard(
            snapshot: snap,
            samples: _ctrl.trafficHistory,
            peakRate: _ctrl.peakRate,
            strings: s,
          ),
          if (snap.profiles.isNotEmpty) ...<Widget>[
            const SizedBox(height: 18),
            Row(
              children: <Widget>[
                Text(
                  s.profilesTitle,
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: palette.textSecondary,
                  ),
                ),
                const Spacer(),
                TextButton.icon(
                  onPressed: () => _openEditor(),
                  icon: const Icon(Icons.add_rounded, size: 16),
                  label: Text(s.addProfile),
                ),
              ],
            ),
            const SizedBox(height: 6),
            for (final profile in snap.profiles) ...<Widget>[
              ProfileCard(
                profile: profile,
                strings: s,
                isConnected: snap.connected,
                activeStatusLabel: snap.status,
                onSelect: () => _ctrl.selectProfile(profile.id),
                onConnect: () => _ctrl.connectProfile(profile.id),
                onEdit: () => _openEditor(existing: profile),
                onDelete: () => _confirmDelete(profile),
              ),
              const SizedBox(height: 10),
            ],
          ],
        ],
      );
    }

    if (_tabIndex == 1) {
      if (snap.profiles.isEmpty) {
        return Center(
          child: Container(
            padding: const EdgeInsets.all(24),
            decoration: BoxDecoration(
              color: palette.surface,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(color: palette.border),
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Icon(Icons.dns_outlined, size: 40, color: palette.textMuted),
                const SizedBox(height: 12),
                Text(
                  s.noProfilesTitle,
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                    color: palette.textPrimary,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  s.noProfilesBody,
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 13, color: palette.textSecondary),
                ),
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: () => _openEditor(),
                  icon: const Icon(Icons.add_rounded, size: 18),
                  label: Text(s.addProfile),
                  style: FilledButton.styleFrom(
                    backgroundColor: palette.accent,
                    foregroundColor: Colors.white,
                  ),
                ),
              ],
            ),
          ),
        );
      }
      return ListView.separated(
        itemCount: snap.profiles.length,
        separatorBuilder: (_, _) => const SizedBox(height: 10),
        itemBuilder: (context, index) {
          final profile = snap.profiles[index];
          return ProfileCard(
            profile: profile,
            strings: s,
            isConnected: snap.connected,
            activeStatusLabel: snap.status,
            onSelect: () => _ctrl.selectProfile(profile.id),
            onConnect: () => _ctrl.connectProfile(profile.id),
            onEdit: () => _openEditor(existing: profile),
            onDelete: () => _confirmDelete(profile),
          );
        },
      );
    }

    return ActivityLogView(
      lines: _ctrl.filteredActivity,
      filter: _ctrl.logFilter,
      strings: s,
      version: snap.version,
      platform: snap.platform,
      confirmClearArmed: _ctrl.confirmClearArmed,
      onFilterChanged: _ctrl.setLogFilter,
      onExport: _ctrl.exportActivityLog,
      onClear: _ctrl.requestClearActivity,
      onRestoreNetwork: _ctrl.restoreNetwork,
    );
  }
}

class _ErrorBanner extends StatelessWidget {
  const _ErrorBanner({
    required this.message,
    required this.serviceUnavailable,
    required this.strings,
    required this.palette,
    required this.onRetry,
    required this.onDismiss,
  });

  final String message;
  final bool serviceUnavailable;
  final PortaStrings strings;
  final PortaPalette palette;
  final VoidCallback onRetry;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: palette.danger.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: palette.danger.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: <Widget>[
          Icon(Icons.error_outline_rounded, size: 18, color: palette.danger),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                if (serviceUnavailable)
                  Text(
                    strings.daemonDisconnectedTitle,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: palette.danger,
                    ),
                  ),
                Text(
                  message,
                  style: TextStyle(fontSize: 12, color: palette.textPrimary),
                ),
              ],
            ),
          ),
          if (serviceUnavailable)
            TextButton(
              onPressed: onRetry,
              child: Text(strings.retry),
            ),
          IconButton(
            onPressed: onDismiss,
            icon: Icon(Icons.close_rounded, size: 16, color: palette.textMuted),
            visualDensity: VisualDensity.compact,
          ),
        ],
      ),
    );
  }
}
