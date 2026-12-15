import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../services/notification_service.dart';
import '../services/porta_controller.dart';
import '../services/update_checker.dart';
import '../theme/porta_theme.dart';
import '../theme/responsive.dart';
import '../widgets/account_dialog.dart';
import '../widgets/activity_log_view.dart';
import '../widgets/diagnostics_dialog.dart';
import '../widgets/profile_card.dart';
import '../widgets/profile_editor_sheet.dart';
import '../widgets/security_backup_dialog.dart';
import '../widgets/share_profile_dialog.dart';
import '../widgets/status_hero_card.dart';
import '../widgets/traffic_card.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.controller});

  final PortaController controller;

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> with WidgetsBindingObserver {
  int _tabIndex = 0;
  bool _openingPendingLink = false;
  final TextEditingController _profileSearchCtrl = TextEditingController();
  String _profileSearchQuery = '';

  PortaController get _ctrl => widget.controller;

  bool get _isMobilePlatform =>
      _ctrl.backend.platformName == 'android' ||
      _ctrl.backend.platformName == 'ios';

  void _hapticImpact() {
    if (_isMobilePlatform) {
      HapticFeedback.mediumImpact();
    }
  }

  void _hapticSelection() {
    if (_isMobilePlatform) {
      HapticFeedback.selectionClick();
    }
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _ctrl.addListener(_checkPendingDeepLink);
    WidgetsBinding.instance.addPostFrameCallback((_) => _checkPendingDeepLink());
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      _ctrl.lockAppIfEnabled();
    }
  }

  @override
  void didUpdateWidget(covariant HomeScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_checkPendingDeepLink);
      widget.controller.addListener(_checkPendingDeepLink);
      WidgetsBinding.instance.addPostFrameCallback((_) => _checkPendingDeepLink());
    }
  }

  @override
  void dispose() {
    _profileSearchCtrl.dispose();
    WidgetsBinding.instance.removeObserver(this);
    _ctrl.removeListener(_checkPendingDeepLink);
    super.dispose();
  }

  void _checkPendingDeepLink() {
    if (!mounted || _openingPendingLink || _ctrl.appLocked) return;
    if (_ctrl.pendingProfileUri == null) return;
    final uri = _ctrl.takePendingProfileUri();
    if (uri == null || uri.isEmpty) return;
    _openingPendingLink = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      try {
        if (mounted) {
          await _openEditor(initialProfileUri: uri);
        }
      } finally {
        _openingPendingLink = false;
        if (mounted && _ctrl.pendingProfileUri != null) {
          _checkPendingDeepLink();
        }
      }
    });
  }

  Future<void> _openEditor({
    PortaProfile? existing,
    String? initialProfileUri,
  }) async {
    final screenWidth = MediaQuery.sizeOf(context).width;
    if (PortaLayout.useDialogEditor(screenWidth)) {
      await showDialog<bool>(
        context: context,
        useSafeArea: true,
        builder: (ctx) => Dialog(
          backgroundColor: Colors.transparent,
          elevation: 0,
          insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxWidth: 560,
              maxHeight: MediaQuery.sizeOf(ctx).height * 0.88,
            ),
            child: ProfileEditorSheet(
              strings: _ctrl.strings,
              supportsConnectAtLogin: _ctrl.backend.supportsConnectAtLogin,
              supportsQrScan: _ctrl.backend.supportsQrScan,
              supportsPerAppSplitTunnel: _ctrl.backend.supportsPerAppSplitTunnel,
              supportsTrustedWifiSsids: _ctrl.backend.supportsTrustedWifiSsids,
              supportsStrictLeakGuard: _ctrl.backend.supportsStrictLeakGuard,
              isIOS: _ctrl.backend.platformName == 'ios',
              supportsBrowserFingerprint: _ctrl.backend.supportsBrowserFingerprint,
              supportsLocalProxy: _ctrl.backend.supportsLocalProxy,
              asDialog: true,
              initialProfileUri: initialProfileUri,
              onScanQr: _ctrl.scanQrCode,
              onListInstalledApps: _ctrl.listInstalledApps,
              onSave: _ctrl.saveProfile,
              getError: () => _ctrl.errorMessage,
              existing: existing,
            ),
          ),
        ),
      );
      return;
    }

    await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (ctx) => ProfileEditorSheet(
        strings: _ctrl.strings,
        supportsConnectAtLogin: _ctrl.backend.supportsConnectAtLogin,
        supportsQrScan: _ctrl.backend.supportsQrScan,
        supportsPerAppSplitTunnel: _ctrl.backend.supportsPerAppSplitTunnel,
        supportsTrustedWifiSsids: _ctrl.backend.supportsTrustedWifiSsids,
        supportsStrictLeakGuard: _ctrl.backend.supportsStrictLeakGuard,
        isIOS: _ctrl.backend.platformName == 'ios',
        supportsBrowserFingerprint: _ctrl.backend.supportsBrowserFingerprint,
        supportsLocalProxy: _ctrl.backend.supportsLocalProxy,
        initialProfileUri: initialProfileUri,
        onScanQr: _ctrl.scanQrCode,
        onListInstalledApps: _ctrl.listInstalledApps,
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
        final layout = PortaLayout.of(context);
        final useRail = layout != PortaLayoutClass.compact;
        final extendedRail = layout == PortaLayoutClass.expanded;

        final maxContentWidth = switch (layout) {
          PortaLayoutClass.compact => 680.0,
          PortaLayoutClass.medium => 960.0,
          PortaLayoutClass.expanded => 1200.0,
        };
        final contentPadding = switch (layout) {
          PortaLayoutClass.compact => const EdgeInsets.fromLTRB(16, 4, 16, 12),
          PortaLayoutClass.medium => const EdgeInsets.fromLTRB(20, 12, 20, 16),
          PortaLayoutClass.expanded => const EdgeInsets.fromLTRB(24, 14, 24, 20),
        };

        final mainContent = Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(maxWidth: maxContentWidth),
            child: Padding(
              padding: contentPadding,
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
                  if (_ctrl.availableUpdate != null)
                    _UpdateBanner(
                      update: _ctrl.availableUpdate!,
                      strings: s,
                      palette: palette,
                      onCopyLink: () async {
                        await Clipboard.setData(
                          ClipboardData(text: _ctrl.availableUpdate!.downloadUrl),
                        );
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(content: Text(s.downloadLinkCopied)),
                          );
                        }
                      },
                      onDismiss: _ctrl.dismissUpdate,
                    ),
                  if (_ctrl.latestNotice != null)
                    _NoticeBanner(
                      notice: _ctrl.latestNotice!,
                      palette: palette,
                      onDismiss: _ctrl.dismissNotice,
                    ),
                  Expanded(
                    child: _buildTabContent(snap, palette),
                  ),
                ],
              ),
            ),
          ),
        );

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
                tooltip: s.diagnosticsTitle,
                onPressed: _openDiagnostics,
                icon: Icon(
                  Icons.health_and_safety_outlined,
                  size: 19,
                  color: palette.textSecondary,
                ),
              ),
              IconButton(
                tooltip: s.toolsTitle,
                onPressed: _openSecurityBackup,
                icon: Icon(
                  Icons.lock_outline_rounded,
                  size: 19,
                  color: _ctrl.appLockEnabled
                      ? palette.accent
                      : palette.textSecondary,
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
            child: useRail
                ? Row(
                    children: <Widget>[
                      NavigationRail(
                        selectedIndex: _tabIndex,
                        extended: extendedRail,
                        minWidth: 80,
                        minExtendedWidth: 204,
                        labelType: extendedRail
                            ? NavigationRailLabelType.none
                            : NavigationRailLabelType.all,
                        backgroundColor: palette.surface,
                        indicatorColor: palette.accentSoft,
                        onDestinationSelected: (i) =>
                            setState(() => _tabIndex = i),
                        destinations: <NavigationRailDestination>[
                          NavigationRailDestination(
                            icon: const Icon(Icons.dashboard_outlined),
                            selectedIcon: Icon(
                              Icons.dashboard_rounded,
                              color: palette.accent,
                            ),
                            label: Text(s.navHome),
                          ),
                          NavigationRailDestination(
                            icon: const Icon(Icons.dns_outlined),
                            selectedIcon: Icon(
                              Icons.dns_rounded,
                              color: palette.accent,
                            ),
                            label: Text(s.navProfiles),
                          ),
                          NavigationRailDestination(
                            icon: const Icon(Icons.receipt_long_outlined),
                            selectedIcon: Icon(
                              Icons.receipt_long_rounded,
                              color: palette.accent,
                            ),
                            label: Text(s.navLogs),
                          ),
                        ],
                      ),
                      VerticalDivider(
                        width: 1,
                        thickness: 1,
                        color: palette.border,
                      ),
                      Expanded(child: mainContent),
                    ],
                  )
                : mainContent,
          ),
          bottomNavigationBar: useRail
              ? null
              : NavigationBar(
                  selectedIndex: _tabIndex,
                  backgroundColor: palette.surface,
                  indicatorColor: palette.accentSoft,
                  height: 64,
                  onDestinationSelected: (i) => setState(() => _tabIndex = i),
                  destinations: <NavigationDestination>[
                    NavigationDestination(
                      icon: const Icon(Icons.dashboard_outlined),
                      selectedIcon:
                          Icon(Icons.dashboard_rounded, color: palette.accent),
                      label: s.navHome,
                    ),
                    NavigationDestination(
                      icon: const Icon(Icons.dns_outlined),
                      selectedIcon:
                          Icon(Icons.dns_rounded, color: palette.accent),
                      label: s.navProfiles,
                    ),
                    NavigationDestination(
                      icon: const Icon(Icons.receipt_long_outlined),
                      selectedIcon: Icon(
                        Icons.receipt_long_rounded,
                        color: palette.accent,
                      ),
                      label: s.navLogs,
                    ),
                  ],
                ),
        );
      },
    );
  }

  Widget _buildProfileCard(PortaProfile profile, PortaSnapshot snap) {
    final probe = profile.serverUrl.isNotEmpty
        ? _ctrl.gatewayProbes[profile.serverUrl]
        : null;
    return ProfileCard(
      profile: profile,
      strings: _ctrl.strings,
      isConnected: snap.connected,
      activeStatusLabel: snap.status,
      probeResult: probe,
      onManageExits: profile.backupServers.isNotEmpty
          ? () => _openGatewayPicker(profile)
          : null,
      onShare: () => _openShareProfile(profile),
      onDuplicate: () => _duplicateProfile(profile),
      onSelect: () => _ctrl.selectProfile(profile.id),
      onConnect: () => _ctrl.connectProfile(profile.id),
      onEdit: () => _openEditor(existing: profile),
      onDelete: () => _confirmDelete(profile),
    );
  }

  Future<void> _openDiagnostics() async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => DiagnosticsDialog(
        strings: _ctrl.strings,
        onRun: _ctrl.runDiagnostics,
        onExport: _ctrl.exportRawContent,
      ),
    );
  }

  Future<void> _openSecurityBackup() async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => SecurityBackupDialog(controller: _ctrl),
    );
  }

  Future<void> _openAccountDialog(PortaProfile profile) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AccountDialog(controller: _ctrl, profile: profile),
    );
  }

  Future<void> _openShareProfile(PortaProfile profile) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => ShareProfileDialog(controller: _ctrl, profile: profile),
    );
  }

  Future<void> _duplicateProfile(PortaProfile profile) async {
    final copyName = '${profile.name} (${_ctrl.strings.t('Copy', '副本')})';
    final shareUri = await _ctrl.buildShareableProfileUri(
      profile.id,
      overrideName: copyName,
    );
    if (!mounted) return;
    if (shareUri != null && shareUri.isNotEmpty) {
      await _openEditor(initialProfileUri: shareUri);
      return;
    }
    // Fallback when token retrieval is unavailable: pre-populate via a
    // synthetic porta:// URI without token so user only fills in token.
    final fallbackParams = <String>[
      'v=1',
      'name=${Uri.encodeQueryComponent(copyName)}',
      if (profile.serverUrl.isNotEmpty)
        'server=${Uri.encodeQueryComponent(profile.serverUrl)}',
      for (final b in profile.backupServers)
        'backup=${Uri.encodeQueryComponent(b)}',
      if (profile.transport.isNotEmpty)
        'transport=${Uri.encodeQueryComponent(profile.transport)}',
      if (profile.bypassChina) 'bypass_china=1',
      if (profile.allowLan) 'allow_lan=1',
      if (profile.relay.isNotEmpty)
        'relay=${Uri.encodeQueryComponent(profile.relay)}',
      for (final r in profile.excludeRoutes)
        'exclude=${Uri.encodeQueryComponent(r)}',
      for (final d in profile.excludeDomains)
        'exclude_domain=${Uri.encodeQueryComponent(d)}',
    ];
    await _openEditor(
      initialProfileUri: 'porta://profile?${fallbackParams.join('&')}',
    );
  }

  Future<void> _copyProxyEnv(PortaProfile profile) async {
    final cmd = PortaController.formatProxyEnvCommand(
      profile.localProxy,
      _ctrl.snapshot.platform,
    );
    if (cmd.isEmpty) return;
    await Clipboard.setData(ClipboardData(text: cmd));
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            _ctrl.strings.t(
              'Proxy shell command copied to clipboard',
              '终端代理命令已复制到剪贴板',
            ),
          ),
        ),
      );
    }
  }

  Future<void> _openGatewayPicker(PortaProfile profile) async {
    final s = _ctrl.strings;
    if (_ctrl.gatewayProbes.isEmpty && !_ctrl.probingGateways) {
      _ctrl.probeAllGateways();
    }
    await showDialog<void>(
      context: context,
      builder: (ctx) => AnimatedBuilder(
        animation: _ctrl,
        builder: (ctx, _) {
          final palette = PortaPalette.of(ctx);
          final latest = _ctrl.snapshot.profiles
                  .where((p) => p.id == profile.id)
                  .firstOrNull ??
              profile;
          final gateways = <String>[
            if (latest.serverUrl.isNotEmpty) latest.serverUrl,
            ...latest.backupServers,
          ];
          return AlertDialog(
            title: Row(
              children: <Widget>[
                Expanded(child: Text(s.exitNodesTitle)),
                TextButton.icon(
                  onPressed: _ctrl.probingGateways ? null : _ctrl.probeAllGateways,
                  icon: const Icon(Icons.speed_rounded, size: 16),
                  label: Text(
                    _ctrl.probingGateways ? s.testingLatency : s.testLatency,
                  ),
                ),
              ],
            ),
            content: SizedBox(
              width: 440,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 360),
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: <Widget>[
                      for (final url in gateways) ...<Widget>[
                    Builder(
                      builder: (context) {
                        final isPrimary = url == latest.serverUrl;
                        final probe = _ctrl.gatewayProbes[url];
                        final region = inferGatewayRegion(url);
                        final host = url
                            .replaceFirst(RegExp(r'^https?://'), '')
                            .replaceAll(RegExp(r'/$'), '');
                        final rttText = probe == null
                            ? '—'
                            : probe.reachable && probe.latencyMs != null
                                ? '${probe.latencyMs} ms'
                                : s.unreachable;
                        final rttColor = probe == null
                            ? palette.textMuted
                            : !probe.reachable
                                ? palette.danger
                                : (probe.latencyMs ?? 999) < 100
                                    ? palette.accent
                                    : palette.warning;
                        return ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          title: Row(
                            children: <Widget>[
                              if (region != null) ...<Widget>[
                                Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 6,
                                    vertical: 1.5,
                                  ),
                                  decoration: BoxDecoration(
                                    color: palette.surfaceElevated,
                                    borderRadius: BorderRadius.circular(6),
                                    border: Border.all(color: palette.border),
                                  ),
                                  child: Text(
                                    region.code,
                                    style: TextStyle(
                                      fontSize: 10.5,
                                      fontWeight: FontWeight.w700,
                                      color: palette.info,
                                    ),
                                  ),
                                ),
                                const SizedBox(width: 6),
                              ],
                              Expanded(
                                child: Text(
                                  host,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontSize: 13.5,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          subtitle: Text(
                            region != null
                                ? '${region.isZhLabel(s.isZh)} · $rttText'
                                : rttText,
                            style: TextStyle(fontSize: 12, color: rttColor),
                          ),
                          trailing: isPrimary
                              ? Container(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                    vertical: 3,
                                  ),
                                  decoration: BoxDecoration(
                                    color: palette.accentSoft,
                                    borderRadius: BorderRadius.circular(999),
                                  ),
                                  child: Text(
                                    s.primaryExit,
                                    style: TextStyle(
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w600,
                                      color: palette.accent,
                                    ),
                                  ),
                                )
                              : TextButton(
                                  onPressed: _ctrl.busy
                                      ? null
                                      : () async {
                                          await _ctrl.preferGateway(latest, url);
                                        },
                                  child: Text(s.useAsPrimary),
                                ),
                        );
                      },
                    ),
                  ],
                ],
                  ),
                ),
              ),
            ),
            actions: <Widget>[
              if (gateways.length > 1)
                TextButton.icon(
                  onPressed: (_ctrl.probingGateways || _ctrl.busy)
                      ? null
                      : () async {
                          await _ctrl.selectFastestGateway(latest);
                        },
                  icon: const Icon(Icons.auto_awesome_rounded, size: 16),
                  label: Text(s.autoBestExit),
                ),
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(s.done),
              ),
            ],
          );
        },
      ),
    );
  }

  Widget _buildEmptyProfilesCard(PortaPalette palette) {
    final s = _ctrl.strings;
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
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
      ),
    );
  }

  Widget _buildProfilesHeader(PortaPalette palette) {
    final s = _ctrl.strings;
    return Row(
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
          onPressed: _ctrl.probingGateways ? null : _ctrl.probeAllGateways,
          icon: const Icon(Icons.speed_rounded, size: 16),
          label: Text(_ctrl.probingGateways ? s.testingLatency : s.testLatency),
        ),
        TextButton.icon(
          onPressed: () => _openEditor(),
          icon: const Icon(Icons.add_rounded, size: 16),
          label: Text(s.addProfile),
        ),
      ],
    );
  }

  Widget _buildQuickProfileSwitcher(PortaSnapshot snap, PortaPalette palette) {
    if (snap.profiles.length < 2) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: SizedBox(
        height: 36,
        child: ListView.separated(
          scrollDirection: Axis.horizontal,
          itemCount: snap.profiles.length,
          separatorBuilder: (_, _) => const SizedBox(width: 8),
          itemBuilder: (context, index) {
            final p = snap.profiles[index];
            final active = p.active || p.id == snap.activeProfileId;
            final selected = p.selected || p.id == snap.selectedProfileId;
            final region = p.serverUrl.isNotEmpty
                ? inferGatewayRegion(p.serverUrl)
                : null;
            final label = region != null ? '${region.code} · ${p.name}' : p.name;
            return ChoiceChip(
              label: Text(
                label,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: active
                      ? palette.accent
                      : selected
                          ? palette.textPrimary
                          : palette.textSecondary,
                ),
              ),
              selected: selected || active,
              selectedColor: active
                  ? palette.accentSoft
                  : palette.surfaceElevated,
              backgroundColor: palette.surface,
              side: BorderSide(
                color: active
                    ? palette.accent.withValues(alpha: 0.6)
                    : selected
                        ? palette.borderStrong
                        : palette.border,
              ),
              visualDensity: VisualDensity.compact,
              onSelected: _ctrl.busy
                  ? null
                  : (_) {
                      if (!selected) {
                        _hapticSelection();
                        _ctrl.selectProfile(p.id);
                      }
                    },
            );
          },
        ),
      ),
    );
  }

  Widget _buildTabContent(PortaSnapshot snap, PortaPalette palette) {
    final s = _ctrl.strings;
    if (_tabIndex == 0) {
      return LayoutBuilder(
        builder: (context, constraints) {
          final quickSwitcher = _buildQuickProfileSwitcher(snap, palette);
          final heroProfile = snap.activeProfile ?? snap.selectedProfile;
          final activeExitUrl = snap.connectedServer.isNotEmpty
              ? snap.connectedServer
              : (heroProfile?.serverUrl ?? '');
          final activeProbe = activeExitUrl.isNotEmpty
              ? _ctrl.gatewayProbes[activeExitUrl]
              : null;
          final statusCard = StatusHeroCard(
            snapshot: snap,
            strings: s,
            sessionDuration: _ctrl.sessionDuration,
            busy: _ctrl.busy,
            activeExitProbe: activeProbe,
            onToggleBypassChina: heroProfile != null
                ? () {
                    _hapticSelection();
                    _ctrl.toggleBypassChina(heroProfile);
                  }
                : null,
            onFastestExit: (heroProfile != null &&
                    heroProfile.backupServers.isNotEmpty)
                ? () async {
                    _hapticSelection();
                    final chosen =
                        await _ctrl.selectFastestGateway(heroProfile);
                    if (!context.mounted) return;
                    final host = chosen
                        ?.replaceFirst(RegExp(r'^https?://'), '')
                        .replaceAll(RegExp(r'/$'), '');
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(
                        content: Text(
                          host != null
                              ? s.t('Fastest exit: $host', '已切换至最快节点：$host')
                              : s.t(
                                  'No reachable gateway responded.',
                                  '暂无可达网关响应。',
                                ),
                        ),
                      ),
                    );
                  }
                : null,
            onCopyProxyEnv:
                (heroProfile != null && heroProfile.localProxy.isNotEmpty)
                    ? () => _copyProxyEnv(heroProfile)
                    : null,
            onOpenAccount: heroProfile != null
                ? () => _openAccountDialog(heroProfile)
                : null,
            onOpenCaptivePortal: () => _ctrl.openCaptivePortalBrowser(),
            onToggleConnect: () {
              _hapticImpact();
              _ctrl.togglePrimaryConnection();
            },
            onRestoreNetwork: _ctrl.restoreNetwork,
            onSignInNetwork: _ctrl.signInNetwork,
            onAddProfile: () => _openEditor(),
          );
          final trafficCard = TrafficCard(
            snapshot: snap,
            samples: _ctrl.trafficHistory,
            peakRate: _ctrl.peakRate,
            strings: s,
          );

          if (PortaLayout.useTwoPaneOverview(constraints.maxWidth)) {
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Expanded(
                  flex: 11,
                  child: ListView(
                    children: <Widget>[
                      quickSwitcher,
                      statusCard,
                      const SizedBox(height: 14),
                      trafficCard,
                    ],
                  ),
                ),
                const SizedBox(width: 18),
                Expanded(
                  flex: 10,
                  child: snap.profiles.isEmpty
                      ? _buildEmptyProfilesCard(palette)
                      : ListView(
                          children: <Widget>[
                            _buildProfilesHeader(palette),
                            const SizedBox(height: 6),
                            for (final profile in snap.profiles) ...<Widget>[
                              _buildProfileCard(profile, snap),
                              const SizedBox(height: 10),
                            ],
                          ],
                        ),
                ),
              ],
            );
          }

          final columns = PortaLayout.profileGridColumns(constraints.maxWidth);
          return ListView(
            children: <Widget>[
              quickSwitcher,
              statusCard,
              const SizedBox(height: 14),
              trafficCard,
              if (snap.profiles.isNotEmpty) ...<Widget>[
                const SizedBox(height: 18),
                _buildProfilesHeader(palette),
                const SizedBox(height: 6),
                _ResponsiveProfileRows(
                  profiles: snap.profiles,
                  columns: columns,
                  itemBuilder: (profile) => _buildProfileCard(profile, snap),
                ),
              ],
            ],
          );
        },
      );
    }

    if (_tabIndex == 1) {
      if (snap.profiles.isEmpty) {
        return _buildEmptyProfilesCard(palette);
      }
      final q = _profileSearchQuery.trim().toLowerCase();
      final visibleProfiles = q.isEmpty
          ? snap.profiles
          : snap.profiles.where((p) {
              final region =
                  p.serverUrl.isNotEmpty ? inferGatewayRegion(p.serverUrl) : null;
              return p.name.toLowerCase().contains(q) ||
                  p.serverUrl.toLowerCase().contains(q) ||
                  (region?.code.toLowerCase().contains(q) ?? false) ||
                  (region?.enName.toLowerCase().contains(q) ?? false) ||
                  (region?.zhName.toLowerCase().contains(q) ?? false);
            }).toList(growable: false);

      return Column(
        children: <Widget>[
          if (snap.profiles.length >= 4 ||
              _profileSearchQuery.isNotEmpty) ...<Widget>[
            TextField(
              controller: _profileSearchCtrl,
              decoration: InputDecoration(
                hintText: s.t(
                  'Search profiles by name, host or region',
                  '按名称、网关或地区搜索配置',
                ),
                prefixIcon: const Icon(Icons.search_rounded, size: 18),
                suffixIcon: _profileSearchQuery.isNotEmpty
                    ? IconButton(
                        onPressed: () {
                          _profileSearchCtrl.clear();
                          setState(() => _profileSearchQuery = '');
                        },
                        icon: const Icon(Icons.close_rounded, size: 16),
                      )
                    : null,
                isDense: true,
              ),
              onChanged: (v) => setState(() => _profileSearchQuery = v),
            ),
            const SizedBox(height: 12),
          ],
          Expanded(
            child: visibleProfiles.isEmpty
                ? Center(
                    child: Text(
                      s.t('No profiles match your search.', '没有匹配的配置。'),
                      style: TextStyle(fontSize: 13, color: palette.textMuted),
                    ),
                  )
                : LayoutBuilder(
                    builder: (context, constraints) {
                      final columns =
                          PortaLayout.profileGridColumns(constraints.maxWidth);
                      if (columns <= 1) {
                        return ListView.separated(
                          itemCount: visibleProfiles.length,
                          separatorBuilder: (_, _) =>
                              const SizedBox(height: 10),
                          itemBuilder: (context, index) => _buildProfileCard(
                            visibleProfiles[index],
                            snap,
                          ),
                        );
                      }
                      final rowCount =
                          (visibleProfiles.length + columns - 1) ~/ columns;
                      return ListView.separated(
                        itemCount: rowCount,
                        separatorBuilder: (_, _) => const SizedBox(height: 12),
                        itemBuilder: (context, rowIndex) {
                          final start = rowIndex * columns;
                          return Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              for (var col = 0; col < columns; col++) ...<Widget>[
                                if (col > 0) const SizedBox(width: 12),
                                Expanded(
                                  child: start + col < visibleProfiles.length
                                      ? _buildProfileCard(
                                          visibleProfiles[start + col],
                                          snap,
                                        )
                                      : const SizedBox.shrink(),
                                ),
                              ],
                            ],
                          );
                        },
                      );
                    },
                  ),
          ),
        ],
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
      onDiagnose: _openDiagnostics,
    );
  }
}

class _ResponsiveProfileRows extends StatelessWidget {
  const _ResponsiveProfileRows({
    required this.profiles,
    required this.columns,
    required this.itemBuilder,
  });

  final List<PortaProfile> profiles;
  final int columns;
  final Widget Function(PortaProfile profile) itemBuilder;

  @override
  Widget build(BuildContext context) {
    if (columns <= 1) {
      return Column(
        children: <Widget>[
          for (final profile in profiles) ...<Widget>[
            itemBuilder(profile),
            const SizedBox(height: 10),
          ],
        ],
      );
    }
    final rowCount = (profiles.length + columns - 1) ~/ columns;
    return Column(
      children: <Widget>[
        for (var row = 0; row < rowCount; row++) ...<Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              for (var col = 0; col < columns; col++) ...<Widget>[
                if (col > 0) const SizedBox(width: 12),
                Expanded(
                  child: row * columns + col < profiles.length
                      ? itemBuilder(profiles[row * columns + col])
                      : const SizedBox.shrink(),
                ),
              ],
            ],
          ),
          const SizedBox(height: 12),
        ],
      ],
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

class _UpdateBanner extends StatelessWidget {
  const _UpdateBanner({
    required this.update,
    required this.strings,
    required this.palette,
    required this.onCopyLink,
    required this.onDismiss,
  });

  final UpdateInfo update;
  final PortaStrings strings;
  final PortaPalette palette;
  final VoidCallback onCopyLink;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: palette.info.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: palette.info.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: <Widget>[
          Icon(Icons.system_update_alt_rounded, size: 18, color: palette.info),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              strings.updateAvailableTitle(update.latestVersion),
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: palette.textPrimary,
              ),
            ),
          ),
          TextButton(
            onPressed: onCopyLink,
            child: Text(strings.copyDownloadLink),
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

class _NoticeBanner extends StatelessWidget {
  const _NoticeBanner({
    required this.notice,
    required this.palette,
    required this.onDismiss,
  });

  final PortaNotice notice;
  final PortaPalette palette;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final color = notice.isWarning ? palette.warning : palette.accent;
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: color.withValues(alpha: 0.45)),
      ),
      child: Row(
        children: <Widget>[
          Icon(
            notice.isWarning
                ? Icons.notifications_active_outlined
                : Icons.auto_fix_high_rounded,
            size: 18,
            color: color,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  notice.title,
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                    color: palette.textPrimary,
                  ),
                ),
                Text(
                  notice.body,
                  style: TextStyle(
                    fontSize: 11.5,
                    color: palette.textSecondary,
                  ),
                ),
              ],
            ),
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

class PortaAppLockGate extends StatefulWidget {
  const PortaAppLockGate({
    super.key,
    required this.controller,
    required this.palette,
  });

  final PortaController controller;
  final PortaPalette palette;

  @override
  State<PortaAppLockGate> createState() => _PortaAppLockGateState();
}

class _PortaAppLockGateState extends State<PortaAppLockGate> {
  final TextEditingController _pinCtrl = TextEditingController();
  String? _error;
  bool _verifying = false;
  bool _promptedBiometrics = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _maybeTriggerBio());
  }

  Future<void> _maybeTriggerBio() async {
    if (_promptedBiometrics || !mounted) return;
    if (!widget.controller.appLockUseBiometrics) return;
    _promptedBiometrics = true;
    final avail = await widget.controller.backend.canAuthenticateBiometrics();
    if (avail && mounted && widget.controller.appLocked) {
      await widget.controller.unlockWithBiometrics();
    }
  }

  @override
  void dispose() {
    _pinCtrl.dispose();
    super.dispose();
  }

  Future<void> _submitPin() async {
    if (_verifying) return;
    setState(() {
      _verifying = true;
      _error = null;
    });
    final ok = await widget.controller.unlockWithPinAsync(_pinCtrl.text.trim());
    if (!mounted) return;
    setState(() {
      _verifying = false;
      if (!ok) {
        _error = widget.controller.strings.invalidPin;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final s = widget.controller.strings;
    final palette = widget.palette;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 360),
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Container(
                    width: 60,
                    height: 60,
                    decoration: BoxDecoration(
                      color: palette.accentSoft,
                      borderRadius: BorderRadius.circular(18),
                      border: Border.all(
                        color: palette.accent.withValues(alpha: 0.45),
                      ),
                    ),
                    child: Icon(
                      Icons.lock_rounded,
                      size: 30,
                      color: palette.accent,
                    ),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    s.unlockPorta,
                    style: TextStyle(
                      fontSize: 20,
                      fontWeight: FontWeight.w700,
                      color: palette.textPrimary,
                    ),
                  ),
                  const SizedBox(height: 16),
                  if (widget.controller.appLockUseBiometrics) ...<Widget>[
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        onPressed: () =>
                            widget.controller.unlockWithBiometrics(),
                        style: FilledButton.styleFrom(
                          minimumSize: const Size.fromHeight(46),
                          backgroundColor: palette.accent,
                          foregroundColor: Colors.white,
                        ),
                        icon: const Icon(Icons.fingerprint_rounded, size: 20),
                        label: Text(s.unlockWithBiometrics),
                      ),
                    ),
                    const SizedBox(height: 14),
                  ],
                  if (widget.controller.appLockHasPin) ...<Widget>[
                    TextField(
                      controller: _pinCtrl,
                      obscureText: true,
                      keyboardType: TextInputType.number,
                      onSubmitted: (_) => _submitPin(),
                      decoration: InputDecoration(
                        labelText: s.enterPinHint,
                        errorText: _error,
                      ),
                    ),
                    const SizedBox(height: 12),
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton(
                        onPressed: _submitPin,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size.fromHeight(44),
                        ),
                        child: Text(s.unlockPorta),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
