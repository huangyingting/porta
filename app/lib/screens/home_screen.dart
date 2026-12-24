import 'package:cupertino_ui/cupertino_ui.dart';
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
import '../widgets/settings_view.dart';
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
  final Set<int> _mountedTabs = <int>{0};
  bool _openingPendingLink = false;
  final TextEditingController _profileSearchCtrl = TextEditingController();
  String _profileSearchQuery = '';

  PortaController get _ctrl => widget.controller;

  bool get _isIOS => _ctrl.backend.platformName == 'ios';

  bool get _isMobilePlatform =>
      _ctrl.backend.platformName == 'android' || _isIOS;

  bool get _useFullScreenPages =>
      !PortaLayout.useDialogEditor(MediaQuery.sizeOf(context).width);

  void _selectTab(int index) {
    if (_tabIndex == index && _mountedTabs.contains(index)) return;
    setState(() {
      _tabIndex = index;
      _mountedTabs.add(index);
    });
  }

  Future<T?> _pushPage<T>(Widget page) {
    return Navigator.of(context).push<T>(
      _isIOS
          ? CupertinoPageRoute<T>(builder: (_) => page)
          : MaterialPageRoute<T>(builder: (_) => page),
    );
  }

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
    final isForeground = state == AppLifecycleState.resumed;
    _ctrl.setAppForeground(isForeground);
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
    final bodyText = s.t(
      'Delete profile "${profile.name}"? This removes its saved access token.',
      '确定删除配置“${profile.name}”吗？保存的访问令牌将被移除。',
    );
    final bool? confirmed;
    if (_isIOS) {
      confirmed = await showCupertinoDialog<bool>(
        context: context,
        builder: (ctx) => CupertinoAlertDialog(
          title: Text(s.deleteProfile),
          content: Text(bodyText),
          actions: <Widget>[
            CupertinoDialogAction(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(s.cancel),
            ),
            CupertinoDialogAction(
              isDestructiveAction: true,
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(s.deleteProfile),
            ),
          ],
        ),
      );
    } else {
      confirmed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(s.deleteProfile),
          content: Text(bodyText),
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
    }
    if (confirmed == true) {
      await _ctrl.deleteProfile(profile.id);
    }
  }

  Future<void> _handleUpdateDownload() async {
    final s = _ctrl.strings;
    final res = await _ctrl.openAuthenticatedUpdateDownload();
    if (!mounted) return;
    if (res.opened && res.authenticated) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(s.openingDownloads)),
      );
      return;
    }
    if (!res.authenticated &&
        res.fallbackToken != null &&
        res.fallbackToken!.isNotEmpty) {
      await Clipboard.setData(ClipboardData(text: res.fallbackToken!));
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(s.fallbackTokenCopied)),
      );
      return;
    }
    if (res.url != null && res.url!.isNotEmpty) {
      await Clipboard.setData(ClipboardData(text: res.url!));
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(s.downloadLinkCopied)),
      );
    }
  }

  Future<void> _handleCopyUpdateLink() async {
    final s = _ctrl.strings;
    final resolved = await _ctrl.resolveAuthenticatedUpdateDownload();
    if (!mounted || resolved == null) return;
    await Clipboard.setData(ClipboardData(text: resolved.url));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          resolved.authenticated
              ? s.downloadLinkCopied
              : s.portalLoginLinkCopied,
        ),
      ),
    );
  }

  void _openActivityLogPage() {
    _pushPage<void>(
      _ActivityLogPage(
        controller: _ctrl,
        useCupertino: _isIOS,
        onDiagnose: _openDiagnostics,
      ),
    );
  }

  String _compactTitle(PortaStrings s) {
    switch (_tabIndex) {
      case 0:
        return s.appTitle;
      case 1:
        return s.navProfiles;
      default:
        return s.navSettings;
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
          PortaLayoutClass.compact => const EdgeInsets.fromLTRB(16, 8, 16, 12),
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
                      onDownload: _handleUpdateDownload,
                      onCopyLink: _handleCopyUpdateLink,
                      onDismiss: _ctrl.dismissUpdate,
                    ),
                  if (_ctrl.latestNotice != null)
                    _NoticeBanner(
                      notice: _ctrl.latestNotice!,
                      palette: palette,
                      onDismiss: _ctrl.dismissNotice,
                    ),
                  Expanded(
                    child: useRail
                        ? _buildDesktopTabs(snap, palette)
                        : _buildMobileTabs(snap, palette),
                  ),
                ],
              ),
            ),
          ),
        );

        final PreferredSizeWidget appBar;
        if (!useRail && _isIOS) {
          appBar = CupertinoNavigationBar(
            // Opaque surface avoids per-frame BackdropFilter GPU blur passes while scrolling.
            backgroundColor: palette.surface,
            border: Border(bottom: BorderSide(color: palette.border, width: 0.5)),
            middle: Text(
              _compactTitle(s),
              style: TextStyle(
                fontSize: 17,
                fontWeight: FontWeight.w600,
                color: palette.textPrimary,
              ),
            ),
            trailing: _tabIndex == 1
                ? CupertinoButton(
                    padding: EdgeInsets.zero,
                    minimumSize: const Size(32, 32),
                    onPressed: () => _openEditor(),
                    child: Icon(
                      CupertinoIcons.add,
                      size: 24,
                      color: palette.accent,
                    ),
                  )
                : null,
          );
        } else {
          appBar = AppBar(
            titleSpacing: 18,
            title: Row(
              children: <Widget>[
                if (useRail || _tabIndex == 0) ...<Widget>[
                  Container(
                    width: 28,
                    height: 28,
                    decoration: BoxDecoration(
                      color: palette.accentSoft,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(
                        color: palette.accent.withValues(alpha: 0.45),
                      ),
                    ),
                    child: Icon(
                      Icons.shield_rounded,
                      size: 16,
                      color: palette.accent,
                    ),
                  ),
                  const SizedBox(width: 10),
                ],
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      useRail ? s.appTitle : _compactTitle(s),
                      style: TextStyle(
                        fontSize: 16.5,
                        fontWeight: FontWeight.w700,
                        color: palette.textPrimary,
                      ),
                    ),
                    if (useRail || _tabIndex == 0)
                      Text(
                        s.subtitle,
                        style: TextStyle(fontSize: 11, color: palette.textMuted),
                      ),
                  ],
                ),
              ],
            ),
            actions: useRail
                ? <Widget>[
                    IconButton(
                      tooltip: s.addProfile,
                      onPressed: () => _openEditor(),
                      icon: Icon(
                        Icons.add_circle_outline_rounded,
                        color: palette.accent,
                      ),
                    ),
                    const SizedBox(width: 8),
                  ]
                : null,
          );
        }

        final Widget? bottomBar;
        if (useRail) {
          bottomBar = null;
        } else if (_isIOS) {
          bottomBar = CupertinoTabBar(
            currentIndex: _tabIndex,
            backgroundColor: palette.surface,
            activeColor: palette.accent,
            inactiveColor: palette.textMuted,
            border: Border(top: BorderSide(color: palette.border, width: 0.5)),
            onTap: (i) {
              _hapticSelection();
              _selectTab(i);
            },
            items: <BottomNavigationBarItem>[
              BottomNavigationBarItem(
                icon: const Icon(CupertinoIcons.shield),
                activeIcon: const Icon(CupertinoIcons.shield_fill),
                label: s.navConnect,
              ),
              BottomNavigationBarItem(
                icon: const Icon(CupertinoIcons.globe),
                activeIcon: const Icon(CupertinoIcons.globe),
                label: s.navProfiles,
              ),
              BottomNavigationBarItem(
                icon: const Icon(CupertinoIcons.settings),
                activeIcon: const Icon(CupertinoIcons.settings_solid),
                label: s.navSettings,
              ),
            ],
          );
        } else {
          bottomBar = NavigationBar(
            selectedIndex: _tabIndex,
            backgroundColor: palette.surface,
            indicatorColor: palette.accentSoft,
            height: 66,
            onDestinationSelected: (i) {
              _hapticSelection();
              _selectTab(i);
            },
            destinations: <NavigationDestination>[
              NavigationDestination(
                icon: const Icon(Icons.shield_outlined),
                selectedIcon: Icon(Icons.shield_rounded, color: palette.accent),
                label: s.navConnect,
              ),
              NavigationDestination(
                icon: const Icon(Icons.dns_outlined),
                selectedIcon: Icon(Icons.dns_rounded, color: palette.accent),
                label: s.navProfiles,
              ),
              NavigationDestination(
                icon: const Icon(Icons.settings_outlined),
                selectedIcon: Icon(Icons.settings_rounded, color: palette.accent),
                label: s.navSettings,
              ),
            ],
          );
        }

        // Material 3 FAB on Android Profiles tab (standard M3 primary creation affordance).
        final Widget? fab = (!useRail && !_isIOS && _tabIndex == 1)
            ? FloatingActionButton.extended(
                onPressed: () => _openEditor(),
                backgroundColor: palette.accent,
                foregroundColor: Colors.white,
                icon: const Icon(Icons.add_rounded),
                label: Text(s.addProfile),
              )
            : null;

        return Scaffold(
          appBar: appBar,
          floatingActionButton: fab,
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
                        onDestinationSelected: _selectTab,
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
                            icon: const Icon(Icons.receipt_long_outlined),
                            selectedIcon: Icon(
                              Icons.receipt_long_rounded,
                              color: palette.accent,
                            ),
                            label: Text(s.navLogs),
                          ),
                          NavigationRailDestination(
                            icon: const Icon(Icons.settings_outlined),
                            selectedIcon: Icon(
                              Icons.settings_rounded,
                              color: palette.accent,
                            ),
                            label: Text(s.navSettings),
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
          bottomNavigationBar: bottomBar,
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
      activeStatusLabel: _ctrl.strings.statusLabel(
        StatusHeroCard.splitStatusHeadline(snap.status, snap.tone),
      ),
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
    if (_useFullScreenPages) {
      await _pushPage<void>(
        DiagnosticsDialog(
          strings: _ctrl.strings,
          onRun: _ctrl.runDiagnostics,
          onExport: _ctrl.exportRawContent,
          asPage: true,
          useCupertino: _isIOS,
        ),
      );
      return;
    }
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
    if (_useFullScreenPages) {
      await _pushPage<void>(
        SecurityBackupDialog(
          controller: _ctrl,
          asPage: true,
          useCupertino: _isIOS,
        ),
      );
      return;
    }
    await showDialog<void>(
      context: context,
      builder: (ctx) => SecurityBackupDialog(controller: _ctrl),
    );
  }

  Future<void> _openAccountDialog(PortaProfile profile) async {
    if (_useFullScreenPages) {
      await _pushPage<void>(
        AccountDialog(
          controller: _ctrl,
          profile: profile,
          asPage: true,
          useCupertino: _isIOS,
        ),
      );
      return;
    }
    await showDialog<void>(
      context: context,
      builder: (ctx) => AccountDialog(controller: _ctrl, profile: profile),
    );
  }

  Future<void> _openShareProfile(PortaProfile profile) async {
    if (_useFullScreenPages) {
      await _pushPage<void>(
        ShareProfileDialog(
          controller: _ctrl,
          profile: profile,
          asPage: true,
          useCupertino: _isIOS,
        ),
      );
      return;
    }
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
    if (_useFullScreenPages) {
      await _pushPage<void>(
        _GatewayPickerPage(
          controller: _ctrl,
          profile: profile,
          useCupertino: _isIOS,
        ),
      );
      return;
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

  Future<void> _openMobileNodeSheet(PortaSnapshot snap) async {
    final s = _ctrl.strings;
    if (_ctrl.gatewayProbes.isEmpty && !_ctrl.probingGateways) {
      _ctrl.probeAllGateways();
    }
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: !_isIOS,
      backgroundColor: PortaPalette.of(context).surface,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(22)),
      ),
      builder: (ctx) => AnimatedBuilder(
        animation: _ctrl,
        builder: (ctx, _) {
          final palette = PortaPalette.of(ctx);
          final latestSnap = _ctrl.snapshot;
          final hero = latestSnap.activeProfile ?? latestSnap.selectedProfile;
          return SafeArea(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(18, 12, 18, 18),
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxHeight: MediaQuery.sizeOf(ctx).height * 0.65,
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            s.switchNode,
                            style: TextStyle(
                              fontSize: 17,
                              fontWeight: FontWeight.w700,
                              color: palette.textPrimary,
                            ),
                          ),
                        ),
                        TextButton.icon(
                          onPressed: _ctrl.probingGateways
                              ? null
                              : _ctrl.probeAllGateways,
                          icon: const Icon(Icons.speed_rounded, size: 16),
                          label: Text(
                            _ctrl.probingGateways
                                ? s.testingLatency
                                : s.testLatency,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 6),
                    Flexible(
                      child: ListView.separated(
                        shrinkWrap: true,
                        itemCount: latestSnap.profiles.length,
                        separatorBuilder: (_, _) => Divider(
                          height: 1,
                          color: palette.border,
                        ),
                        itemBuilder: (ctx, idx) {
                          final p = latestSnap.profiles[idx];
                          final isSelected = p.selected ||
                              p.active ||
                              p.id == latestSnap.selectedProfileId;
                          final probe = p.serverUrl.isNotEmpty
                              ? _ctrl.gatewayProbes[p.serverUrl]
                              : null;
                          final region = p.serverUrl.isNotEmpty
                              ? inferGatewayRegion(p.serverUrl)
                              : null;
                          final rtt = probe == null
                              ? ''
                              : probe.reachable && probe.latencyMs != null
                                  ? '${probe.latencyMs} ms'
                                  : s.unreachable;
                          return ListTile(
                            contentPadding: const EdgeInsets.symmetric(
                              horizontal: 4,
                            ),
                            leading: Icon(
                              p.active
                                  ? Icons.radio_button_checked_rounded
                                  : isSelected
                                      ? Icons.check_circle_rounded
                                      : Icons.radio_button_unchecked_rounded,
                              color: p.active || isSelected
                                  ? palette.accent
                                  : palette.textMuted,
                            ),
                            title: Text(
                              region != null ? '${region.code} · ${p.name}' : p.name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontWeight: isSelected
                                    ? FontWeight.w700
                                    : FontWeight.w500,
                                color: palette.textPrimary,
                              ),
                            ),
                            subtitle: p.displayEndpoint.isNotEmpty
                                ? Text(
                                    p.displayEndpoint,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 12,
                                      color: palette.textMuted,
                                    ),
                                  )
                                : null,
                            trailing: rtt.isNotEmpty
                                ? Text(
                                    rtt,
                                    style: TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.w600,
                                      color: probe != null && !probe.reachable
                                          ? palette.danger
                                          : palette.accent,
                                    ),
                                  )
                                : null,
                            onTap: _ctrl.busy
                                ? null
                                : () async {
                                    _hapticSelection();
                                    Navigator.of(ctx).pop();
                                    await _ctrl.selectProfile(p.id);
                                  },
                          );
                        },
                      ),
                    ),
                    if (hero != null && hero.backupServers.isNotEmpty) ...<Widget>[
                      const SizedBox(height: 10),
                      SizedBox(
                        width: double.infinity,
                        child: OutlinedButton.icon(
                          onPressed: _ctrl.busy
                              ? null
                              : () {
                                  Navigator.of(ctx).pop();
                                  _openGatewayPicker(hero);
                                },
                          icon: const Icon(Icons.auto_awesome_rounded, size: 16),
                          label: Text(s.exitNodesTitle),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );
  }

  Widget _buildActiveNodeSelectorTile(
    PortaSnapshot snap,
    PortaProfile profile,
    PortaPalette palette,
  ) {
    final s = _ctrl.strings;
    final activeUrl = snap.connectedServer.isNotEmpty
        ? snap.connectedServer
        : profile.serverUrl;
    final probe = activeUrl.isNotEmpty ? _ctrl.gatewayProbes[activeUrl] : null;
    final region =
        activeUrl.isNotEmpty ? inferGatewayRegion(activeUrl) : null;
    final rttLabel = probe == null
        ? null
        : (probe.reachable && probe.latencyMs != null
            ? '${probe.latencyMs} ms'
            : s.unreachable);

    return Material(
      color: palette.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: palette.border, width: 1.1),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(16),
        onTap: () => _openMobileNodeSheet(snap),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 13),
          child: Row(
            children: <Widget>[
              Icon(Icons.public_rounded, size: 20, color: palette.accent),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      s.activeNode,
                      style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      region != null
                          ? '${region.code} · ${profile.name}'
                          : profile.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 14.5,
                        fontWeight: FontWeight.w600,
                        color: palette.textPrimary,
                      ),
                    ),
                  ],
                ),
              ),
              if (rttLabel != null) ...<Widget>[
                Text(
                  rttLabel,
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: probe != null && !probe.reachable
                        ? palette.danger
                        : palette.accent,
                  ),
                ),
                const SizedBox(width: 4),
              ],
              Icon(
                _isIOS
                    ? CupertinoIcons.chevron_forward
                    : Icons.chevron_right_rounded,
                size: 18,
                color: palette.textMuted,
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildStatusHero(
    PortaSnapshot snap,
    PortaPalette palette, {
    required bool compactMobile,
  }) {
    final s = _ctrl.strings;
    final heroProfile = snap.activeProfile ?? snap.selectedProfile;
    final activeExitUrl = snap.connectedServer.isNotEmpty
        ? snap.connectedServer
        : (heroProfile?.serverUrl ?? '');
    final activeProbe =
        activeExitUrl.isNotEmpty ? _ctrl.gatewayProbes[activeExitUrl] : null;
    return StatusHeroCard(
      snapshot: snap,
      strings: s,
      sessionDuration: _ctrl.sessionDuration,
      clockTick: _ctrl.clockTick,
      sessionDurationBuilder: () => _ctrl.sessionDuration,
      busy: _ctrl.busy,
      activeExitProbe: activeProbe,
      onToggleBypassChina: heroProfile != null
          ? () {
              _hapticSelection();
              _ctrl.toggleBypassChina(heroProfile);
            }
          : null,
      onFastestExit: (!compactMobile &&
              heroProfile != null &&
              heroProfile.backupServers.isNotEmpty)
          ? () async {
              _hapticSelection();
              final chosen = await _ctrl.selectFastestGateway(heroProfile);
              if (!mounted) return;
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
      onOpenAccount: (!compactMobile && heroProfile != null)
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
  }

  Widget _buildLiveTrafficCard({required bool active}) {
    if (!active) {
      // Tab is off-screen inside IndexedStack: avoid subscribing to 1s traffic
      // ticks or re-rasterizing the CustomPaint sparkline while hidden.
      return TrafficCard(
        snapshot: _ctrl.snapshot,
        samples: _ctrl.trafficHistory,
        peakRate: _ctrl.peakRate,
        strings: _ctrl.strings,
        revision: _ctrl.trafficTick.value,
      );
    }
    return ValueListenableBuilder<int>(
      valueListenable: _ctrl.trafficTick,
      builder: (_, tick, _) => TrafficCard(
        snapshot: _ctrl.snapshot,
        samples: _ctrl.trafficHistory,
        peakRate: _ctrl.peakRate,
        strings: _ctrl.strings,
        revision: tick,
      ),
    );
  }

  Widget _buildProfilesListPane(
    PortaSnapshot snap,
    PortaPalette palette, {
    required bool showHeader,
    bool showAddInHeader = true,
    double bottomPadding = 16,
  }) {
    final s = _ctrl.strings;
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
        if (showHeader) ...<Widget>[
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
                onPressed: _ctrl.probingGateways ? null : _ctrl.probeAllGateways,
                icon: const Icon(Icons.speed_rounded, size: 16),
                label: Text(
                  _ctrl.probingGateways ? s.testingLatency : s.testLatency,
                ),
              ),
              if (showAddInHeader)
                TextButton.icon(
                  onPressed: () => _openEditor(),
                  icon: const Icon(Icons.add_rounded, size: 16),
                  label: Text(s.addProfile),
                ),
            ],
          ),
          const SizedBox(height: 6),
        ],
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
                        padding: EdgeInsets.only(bottom: bottomPadding),
                        itemCount: visibleProfiles.length,
                        separatorBuilder: (_, _) => const SizedBox(height: 10),
                        itemBuilder: (context, index) => _buildProfileCard(
                          visibleProfiles[index],
                          snap,
                        ),
                      );
                    }
                    final rowCount =
                        (visibleProfiles.length + columns - 1) ~/ columns;
                    return ListView.separated(
                      padding: EdgeInsets.only(bottom: bottomPadding),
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

  /// Mobile 3-tab structure (zero duplication):
  /// - Tab 0: Connect (focused hero + single active-node sheet trigger + live traffic)
  /// - Tab 1: Profiles (single authoritative profile manager)
  /// - Tab 2: Settings (Account, Updates, Power, Security & Backup, Appearance, Diagnostics & Logs)
  Widget _buildMobileTabs(PortaSnapshot snap, PortaPalette palette) {
    final heroProfile = snap.activeProfile ?? snap.selectedProfile;
    return IndexedStack(
      index: _tabIndex.clamp(0, 2),
      children: <Widget>[
        ListView(
          padding: const EdgeInsets.only(bottom: 16),
          children: <Widget>[
            _buildStatusHero(snap, palette, compactMobile: true),
            if (heroProfile != null) ...<Widget>[
              const SizedBox(height: 12),
              _buildActiveNodeSelectorTile(snap, heroProfile, palette),
            ],
            const SizedBox(height: 12),
            _buildLiveTrafficCard(active: _tabIndex == 0),
          ],
        ),
        _mountedTabs.contains(1)
            ? _buildProfilesListPane(
                snap,
                palette,
                showHeader: true,
                showAddInHeader: false,
                bottomPadding: _isIOS ? 24 : 84,
              )
            : const SizedBox.shrink(),
        _mountedTabs.contains(2)
            ? SettingsView(
                controller: _ctrl,
                useCupertino: _isIOS,
                onOpenAccount: _openAccountDialog,
                onOpenSecurityBackup: _openSecurityBackup,
                onOpenDiagnostics: _openDiagnostics,
                onOpenActivityLog: _openActivityLogPage,
                onDownloadUpdate: _handleUpdateDownload,
                onCopyUpdateLink: _handleCopyUpdateLink,
                showActivityLogEntry: true,
              )
            : const SizedBox.shrink(),
      ],
    );
  }

  /// Desktop / Tablet unified 3-tab structure (zero Overview/Profiles duplication):
  /// - Tab 0: Home (two-pane workspace: status + traffic | profiles list)
  /// - Tab 1: Activity (connection log + network diagnostics)
  /// - Tab 2: Settings (Account, Updates, Security & Backup, Appearance & Language)
  Widget _buildDesktopTabs(PortaSnapshot snap, PortaPalette palette) {
    final s = _ctrl.strings;
    return IndexedStack(
      index: _tabIndex.clamp(0, 2),
      children: <Widget>[
        LayoutBuilder(
          builder: (context, constraints) {
            final statusCard =
                _buildStatusHero(snap, palette, compactMobile: false);
            final trafficCard = _buildLiveTrafficCard(active: _tabIndex == 0);
            if (PortaLayout.useTwoPaneOverview(constraints.maxWidth)) {
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Expanded(
                    flex: 11,
                    child: ListView(
                      children: <Widget>[
                        statusCard,
                        const SizedBox(height: 14),
                        trafficCard,
                      ],
                    ),
                  ),
                  const SizedBox(width: 18),
                  Expanded(
                    flex: 10,
                    child: _buildProfilesListPane(
                      snap,
                      palette,
                      showHeader: true,
                      showAddInHeader: true,
                    ),
                  ),
                ],
              );
            }
            return ListView(
              children: <Widget>[
                statusCard,
                const SizedBox(height: 14),
                trafficCard,
                const SizedBox(height: 18),
                SizedBox(
                  height: 360,
                  child: _buildProfilesListPane(
                    snap,
                    palette,
                    showHeader: true,
                    showAddInHeader: true,
                  ),
                ),
              ],
            );
          },
        ),
        _mountedTabs.contains(1)
            ? ActivityLogView(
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
              )
            : const SizedBox.shrink(),
        _mountedTabs.contains(2)
            ? SettingsView(
                controller: _ctrl,
                useCupertino: false,
                onOpenAccount: _openAccountDialog,
                onOpenSecurityBackup: _openSecurityBackup,
                onOpenDiagnostics: _openDiagnostics,
                onOpenActivityLog: _openActivityLogPage,
                onDownloadUpdate: _handleUpdateDownload,
                onCopyUpdateLink: _handleCopyUpdateLink,
                showActivityLogEntry: false,
              )
            : const SizedBox.shrink(),
      ],
    );
  }
}

class _GatewayPickerPage extends StatelessWidget {
  const _GatewayPickerPage({
    required this.controller,
    required this.profile,
    required this.useCupertino,
  });

  final PortaController controller;
  final PortaProfile profile;
  final bool useCupertino;

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: controller,
      builder: (context, _) {
        final palette = PortaPalette.of(context);
        final s = controller.strings;
        final latest = controller.snapshot.profiles
                .where((p) => p.id == profile.id)
                .firstOrNull ??
            profile;
        final gateways = <String>[
          if (latest.serverUrl.isNotEmpty) latest.serverUrl,
          ...latest.backupServers,
        ];
        return Scaffold(
          appBar: useCupertino
              ? CupertinoNavigationBar(
                  backgroundColor: palette.surface,
                  border: Border(
                    bottom: BorderSide(color: palette.border, width: 0.5),
                  ),
                  middle: Text(
                    s.exitNodesTitle,
                    style: TextStyle(color: palette.textPrimary),
                  ),
                  trailing: CupertinoButton(
                    padding: EdgeInsets.zero,
                    minimumSize: Size.zero,
                    onPressed: controller.probingGateways
                        ? null
                        : controller.probeAllGateways,
                    child: Text(
                      controller.probingGateways
                          ? s.testingLatency
                          : s.testLatency,
                      style: TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                        color: controller.probingGateways
                            ? palette.textMuted
                            : palette.accent,
                      ),
                    ),
                  ),
                )
              : AppBar(
                  title: Text(s.exitNodesTitle),
                  actions: <Widget>[
                    TextButton.icon(
                      onPressed: controller.probingGateways
                          ? null
                          : controller.probeAllGateways,
                      icon: const Icon(Icons.speed_rounded, size: 16),
                      label: Text(
                        controller.probingGateways
                            ? s.testingLatency
                            : s.testLatency,
                      ),
                    ),
                  ],
                ),
          body: SafeArea(
            child: Column(
              children: <Widget>[
                Expanded(
                  child: ListView.separated(
                    padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
                    itemCount: gateways.length,
                    separatorBuilder: (_, _) =>
                        Divider(height: 1, color: palette.border),
                    itemBuilder: (context, idx) {
                      final url = gateways[idx];
                      final isPrimary = url == latest.serverUrl;
                      final probe = controller.gatewayProbes[url];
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
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 4,
                          vertical: 2,
                        ),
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
                                  fontSize: 14,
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
                                onPressed: controller.busy
                                    ? null
                                    : () => controller.preferGateway(latest, url),
                                child: Text(s.useAsPrimary),
                              ),
                      );
                    },
                  ),
                ),
                if (gateways.length > 1)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
                    child: SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        onPressed:
                            (controller.probingGateways || controller.busy)
                                ? null
                                : () => controller.selectFastestGateway(latest),
                        style: FilledButton.styleFrom(
                          minimumSize: const Size.fromHeight(46),
                          backgroundColor: palette.accent,
                          foregroundColor: Colors.white,
                        ),
                        icon: const Icon(Icons.auto_awesome_rounded, size: 17),
                        label: Text(s.autoBestExit),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _ActivityLogPage extends StatelessWidget {
  const _ActivityLogPage({
    required this.controller,
    required this.useCupertino,
    required this.onDiagnose,
  });

  final PortaController controller;
  final bool useCupertino;
  final VoidCallback onDiagnose;

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: controller,
      builder: (context, _) {
        final palette = PortaPalette.of(context);
        final s = controller.strings;
        final snap = controller.snapshot;
        return Scaffold(
          appBar: useCupertino
              ? CupertinoNavigationBar(
                  backgroundColor: palette.surface,
                  border: Border(
                    bottom: BorderSide(color: palette.border, width: 0.5),
                  ),
                  middle: Text(
                    s.activityTitle,
                    style: TextStyle(color: palette.textPrimary),
                  ),
                )
              : AppBar(title: Text(s.activityTitle)),
          body: SafeArea(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: ActivityLogView(
                lines: controller.filteredActivity,
                filter: controller.logFilter,
                strings: s,
                version: snap.version,
                platform: snap.platform,
                confirmClearArmed: controller.confirmClearArmed,
                onFilterChanged: controller.setLogFilter,
                onExport: controller.exportActivityLog,
                onClear: controller.requestClearActivity,
                onRestoreNetwork: controller.restoreNetwork,
                onDiagnose: onDiagnose,
              ),
            ),
          ),
        );
      },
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
                  maxLines: 4,
                  overflow: TextOverflow.ellipsis,
                  softWrap: true,
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.35,
                    color: palette.textPrimary,
                  ),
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
    required this.onDownload,
    required this.onCopyLink,
    required this.onDismiss,
  });

  final UpdateInfo update;
  final PortaStrings strings;
  final PortaPalette palette;
  final VoidCallback onDownload;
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
          IconButton(
            tooltip: strings.copyDownloadLink,
            onPressed: onCopyLink,
            icon: Icon(Icons.link_rounded, size: 18, color: palette.info),
            visualDensity: VisualDensity.compact,
          ),
          FilledButton.tonal(
            onPressed: onDownload,
            style: FilledButton.styleFrom(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              minimumSize: Size.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            child: Text(strings.downloadUpdate),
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
                  maxLines: 4,
                  overflow: TextOverflow.ellipsis,
                  softWrap: true,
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
