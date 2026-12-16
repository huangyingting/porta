import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../services/porta_controller.dart';
import '../theme/porta_theme.dart';

/// Platform-native grouped Settings screen:
/// - iOS: `CupertinoListSection.insetGrouped` + `CupertinoSwitch` (Apple HIG)
/// - Android / Desktop: Material 3 tonal surface grouped cards + M3 `Switch`
class SettingsView extends StatefulWidget {
  const SettingsView({
    super.key,
    required this.controller,
    required this.useCupertino,
    required this.onOpenAccount,
    required this.onOpenSecurityBackup,
    required this.onOpenDiagnostics,
    required this.onOpenActivityLog,
    required this.onDownloadUpdate,
    this.onCopyUpdateLink,
    required this.showActivityLogEntry,
  });

  final PortaController controller;
  final bool useCupertino;
  final ValueChanged<PortaProfile> onOpenAccount;
  final VoidCallback onOpenSecurityBackup;
  final VoidCallback onOpenDiagnostics;
  final VoidCallback onOpenActivityLog;
  final Future<void> Function() onDownloadUpdate;
  final Future<void> Function()? onCopyUpdateLink;
  final bool showActivityLogEntry;

  @override
  State<SettingsView> createState() => _SettingsViewState();
}

class _SettingsViewState extends State<SettingsView>
    with WidgetsBindingObserver {
  bool _smartStandby = true;
  bool _batteryExempt = true;
  bool _checkingUpdate = false;
  bool _downloadingUpdate = false;
  String? _updateStatus;

  PortaController get _ctrl => widget.controller;
  PortaStrings get _s => _ctrl.strings;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _loadPowerState();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _loadPowerState();
    }
  }

  Future<void> _loadPowerState() async {
    if (!_ctrl.backend.supportsBatteryOptimization) return;
    final standby = await _ctrl.backend.getSmartStandby();
    final exempt = await _ctrl.backend.isIgnoringBatteryOptimizations();
    if (!mounted) return;
    setState(() {
      _smartStandby = standby;
      _batteryExempt = exempt;
    });
  }

  Future<void> _toggleSmartStandby(bool value) async {
    setState(() => _smartStandby = value);
    final saved = await _ctrl.backend.setSmartStandby(value);
    if (mounted) {
      setState(() => _smartStandby = saved);
    }
  }

  Future<void> _checkUpdatesNow() async {
    setState(() {
      _checkingUpdate = true;
      _updateStatus = null;
    });
    try {
      final info = await _ctrl.checkForUpdates(force: true);
      if (!mounted) return;
      setState(() {
        _updateStatus = info == null ? _s.upToDate : null;
      });
    } finally {
      if (mounted) setState(() => _checkingUpdate = false);
    }
  }

  Future<void> _triggerDownloadUpdate() async {
    if (_downloadingUpdate) return;
    setState(() => _downloadingUpdate = true);
    try {
      await widget.onDownloadUpdate();
    } finally {
      if (mounted) setState(() => _downloadingUpdate = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final snap = _ctrl.snapshot;
    final activeProfile = snap.activeProfile ?? snap.selectedProfile;
    final update = _ctrl.availableUpdate;

    if (widget.useCupertino) {
      return _buildCupertinoSettings(
        context,
        palette,
        snap,
        activeProfile,
        update,
      );
    }
    return _buildMaterialSettings(
      context,
      palette,
      snap,
      activeProfile,
      update,
    );
  }

  Widget _buildCupertinoSettings(
    BuildContext context,
    PortaPalette palette,
    PortaSnapshot snap,
    PortaProfile? activeProfile,
    dynamic update,
  ) {
    final sectionBg = palette.surface;
    return ListView(
      padding: const EdgeInsets.only(top: 4, bottom: 24),
      children: <Widget>[
        CupertinoListSection.insetGrouped(
          backgroundColor: Colors.transparent,
          margin: const EdgeInsets.symmetric(horizontal: 0, vertical: 6),
          decoration: BoxDecoration(
            color: sectionBg,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: palette.border),
          ),
          header: Text(
            _s.aboutSection.toUpperCase(),
            style: TextStyle(fontSize: 12, color: palette.textMuted),
          ),
          children: <Widget>[
            if (activeProfile != null)
              CupertinoListTile.notched(
                leading: Icon(CupertinoIcons.person_crop_circle, color: palette.accent),
                title: Text(
                  _s.t('Account & Devices', '账户与设备'),
                  style: TextStyle(color: palette.textPrimary, fontSize: 15),
                ),
                subtitle: Text(
                  activeProfile.name,
                  style: TextStyle(color: palette.textMuted, fontSize: 12.5),
                ),
                trailing: const CupertinoListTileChevron(),
                onTap: () => widget.onOpenAccount(activeProfile),
              ),
            CupertinoListTile.notched(
              leading: Icon(
                CupertinoIcons.arrow_down_circle,
                color: update != null ? palette.accent : palette.info,
              ),
              title: Text(
                update != null
                    ? _s.updateAvailableTitle(update.latestVersion as String)
                    : _s.checkForUpdates,
                style: TextStyle(color: palette.textPrimary, fontSize: 15),
              ),
              subtitle: Text(
                _updateStatus ??
                    (snap.version.isNotEmpty ? 'v${snap.version}' : ''),
                style: TextStyle(color: palette.textMuted, fontSize: 12.5),
              ),
              trailing: update != null
                  ? Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        if (widget.onCopyUpdateLink != null)
                          CupertinoButton(
                            padding: const EdgeInsets.symmetric(horizontal: 6),
                            minimumSize: Size.zero,
                            onPressed: _downloadingUpdate
                                ? null
                                : () => widget.onCopyUpdateLink!(),
                            child: Icon(
                              CupertinoIcons.link,
                              size: 18,
                              color: palette.info,
                            ),
                          ),
                        CupertinoButton(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 4,
                          ),
                          minimumSize: Size.zero,
                          color: palette.accent,
                          borderRadius: BorderRadius.circular(999),
                          onPressed:
                              _downloadingUpdate ? null : _triggerDownloadUpdate,
                          child: Text(
                            _s.downloadUpdate,
                            style: const TextStyle(
                              fontSize: 12.5,
                              fontWeight: FontWeight.w600,
                              color: Colors.white,
                            ),
                          ),
                        ),
                      ],
                    )
                  : _checkingUpdate
                      ? const CupertinoActivityIndicator(radius: 9)
                      : const CupertinoListTileChevron(),
              onTap: update != null
                  ? (_downloadingUpdate ? null : _triggerDownloadUpdate)
                  : (_checkingUpdate ? null : _checkUpdatesNow),
            ),
          ],
        ),
        CupertinoListSection.insetGrouped(
          backgroundColor: Colors.transparent,
          margin: const EdgeInsets.symmetric(horizontal: 0, vertical: 6),
          decoration: BoxDecoration(
            color: sectionBg,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: palette.border),
          ),
          header: Text(
            _s.toolsTitle.toUpperCase(),
            style: TextStyle(fontSize: 12, color: palette.textMuted),
          ),
          children: <Widget>[
            CupertinoListTile.notched(
              leading: Icon(
                CupertinoIcons.lock_shield,
                color: _ctrl.appLockEnabled ? palette.accent : palette.textSecondary,
              ),
              title: Text(
                _s.toolsTitle,
                style: TextStyle(color: palette.textPrimary, fontSize: 15),
              ),
              subtitle: Text(
                _ctrl.appLockEnabled
                    ? _s.t('App Lock active · Encrypted backup', '应用锁已开启 · 支持加密备份')
                    : _s.t('Biometrics / PIN & .porta-backup', '生物识别 / PIN 锁与加密备份'),
                style: TextStyle(color: palette.textMuted, fontSize: 12.5),
              ),
              trailing: const CupertinoListTileChevron(),
              onTap: widget.onOpenSecurityBackup,
            ),
          ],
        ),
        CupertinoListSection.insetGrouped(
          backgroundColor: Colors.transparent,
          margin: const EdgeInsets.symmetric(horizontal: 0, vertical: 6),
          decoration: BoxDecoration(
            color: sectionBg,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: palette.border),
          ),
          header: Text(
            _s.appearanceSection.toUpperCase(),
            style: TextStyle(fontSize: 12, color: palette.textMuted),
          ),
          children: <Widget>[
            CupertinoListTile.notched(
              leading: Icon(
                palette.isDark ? CupertinoIcons.moon_fill : CupertinoIcons.sun_max_fill,
                color: palette.warning,
              ),
              title: Text(
                _s.darkMode,
                style: TextStyle(color: palette.textPrimary, fontSize: 15),
              ),
              trailing: CupertinoSwitch(
                value: palette.isDark,
                activeTrackColor: palette.accent,
                onChanged: (_) => _ctrl.toggleTheme(),
              ),
            ),
            CupertinoListTile.notched(
              leading: Icon(CupertinoIcons.globe, color: palette.info),
              title: Text(
                _s.languageLabel,
                style: TextStyle(color: palette.textPrimary, fontSize: 15),
              ),
              additionalInfo: Text(
                _s.isZh ? '简体中文' : 'English',
                style: TextStyle(color: palette.textSecondary, fontSize: 14),
              ),
              trailing: const CupertinoListTileChevron(),
              onTap: _ctrl.toggleLocale,
            ),
          ],
        ),
        CupertinoListSection.insetGrouped(
          backgroundColor: Colors.transparent,
          margin: const EdgeInsets.symmetric(horizontal: 0, vertical: 6),
          decoration: BoxDecoration(
            color: sectionBg,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: palette.border),
          ),
          header: Text(
            _s.supportSection.toUpperCase(),
            style: TextStyle(fontSize: 12, color: palette.textMuted),
          ),
          children: <Widget>[
            CupertinoListTile.notched(
              leading: Icon(CupertinoIcons.waveform_path_ecg, color: palette.accent),
              title: Text(
                _s.diagnosticsTitle,
                style: TextStyle(color: palette.textPrimary, fontSize: 15),
              ),
              trailing: const CupertinoListTileChevron(),
              onTap: widget.onOpenDiagnostics,
            ),
            if (widget.showActivityLogEntry)
              CupertinoListTile.notched(
                leading: Icon(CupertinoIcons.doc_text, color: palette.textSecondary),
                title: Text(
                  _s.activityTitle,
                  style: TextStyle(color: palette.textPrimary, fontSize: 15),
                ),
                additionalInfo: Text(
                  '${snap.activity.length}',
                  style: TextStyle(color: palette.textMuted, fontSize: 13),
                ),
                trailing: const CupertinoListTileChevron(),
                onTap: widget.onOpenActivityLog,
              ),
          ],
        ),
      ],
    );
  }

  Widget _buildMaterialSettings(
    BuildContext context,
    PortaPalette palette,
    PortaSnapshot snap,
    PortaProfile? activeProfile,
    dynamic update,
  ) {
    return ListView(
      padding: const EdgeInsets.only(top: 4, bottom: 24),
      children: <Widget>[
        _M3Section(
          title: _s.aboutSection,
          palette: palette,
          children: <Widget>[
            if (activeProfile != null)
              ListTile(
                leading: Icon(Icons.manage_accounts_rounded, color: palette.accent),
                title: Text(_s.t('Account & Devices', '账户与设备')),
                subtitle: Text(activeProfile.name),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: () => widget.onOpenAccount(activeProfile),
              ),
            ListTile(
              leading: Icon(
                Icons.system_update_rounded,
                color: update != null ? palette.accent : palette.info,
              ),
              title: Text(
                update != null
                    ? _s.updateAvailableTitle(update.latestVersion as String)
                    : _s.checkForUpdates,
              ),
              subtitle: Text(
                _updateStatus ??
                    (snap.version.isNotEmpty ? 'v${snap.version}' : ''),
              ),
              trailing: update != null
                  ? Row(
                      mainAxisSize: MainAxisSize.min,
                      children: <Widget>[
                        if (widget.onCopyUpdateLink != null)
                          IconButton(
                            tooltip: _s.copyDownloadLink,
                            onPressed: _downloadingUpdate
                                ? null
                                : () => widget.onCopyUpdateLink!(),
                            icon: Icon(
                              Icons.link_rounded,
                              size: 20,
                              color: palette.info,
                            ),
                            visualDensity: VisualDensity.compact,
                          ),
                        FilledButton.tonal(
                          onPressed:
                              _downloadingUpdate ? null : _triggerDownloadUpdate,
                          child: Text(_s.downloadUpdate),
                        ),
                      ],
                    )
                  : _checkingUpdate
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.chevron_right_rounded),
              onTap: update != null
                  ? (_downloadingUpdate ? null : _triggerDownloadUpdate)
                  : (_checkingUpdate ? null : _checkUpdatesNow),
            ),
          ],
        ),
        if (_ctrl.backend.supportsBatteryOptimization) ...<Widget>[
          const SizedBox(height: 14),
          _M3Section(
            title: _s.powerSection,
            palette: palette,
            children: <Widget>[
              SwitchListTile.adaptive(
                secondary: Icon(Icons.bolt_rounded, color: palette.accent),
                title: Text(_s.smartStandbyTitle),
                subtitle: Text(
                  _s.smartStandbySubtitle,
                  style: TextStyle(fontSize: 12, color: palette.textSecondary),
                ),
                value: _smartStandby,
                onChanged: _toggleSmartStandby,
              ),
              ListTile(
                leading: Icon(
                  Icons.battery_saver_rounded,
                  color: _batteryExempt ? palette.accent : palette.warning,
                ),
                title: Text(_s.batteryOptTitle),
                subtitle: Text(
                  _batteryExempt
                      ? _s.batteryOptExempt
                      : _s.batteryOptRestricted,
                  style: TextStyle(fontSize: 12, color: palette.textSecondary),
                ),
                trailing: _batteryExempt
                    ? Icon(Icons.check_circle_rounded, color: palette.accent, size: 20)
                    : OutlinedButton(
                        onPressed: () async {
                          await _ctrl.backend.requestIgnoreBatteryOptimizations();
                          await _loadPowerState();
                        },
                        child: Text(_s.allowUnrestricted),
                      ),
              ),
            ],
          ),
        ],
        const SizedBox(height: 14),
        _M3Section(
          title: _s.toolsTitle,
          palette: palette,
          children: <Widget>[
            ListTile(
              leading: Icon(
                Icons.lock_outline_rounded,
                color: _ctrl.appLockEnabled ? palette.accent : palette.textSecondary,
              ),
              title: Text(_s.toolsTitle),
              subtitle: Text(
                _ctrl.appLockEnabled
                    ? _s.t('App Lock active · Encrypted .porta-backup', '应用锁已开启 · 支持加密备份')
                    : _s.t('Biometrics / PIN & encrypted .porta-backup', '生物识别 / PIN 锁与加密备份'),
              ),
              trailing: const Icon(Icons.chevron_right_rounded),
              onTap: widget.onOpenSecurityBackup,
            ),
          ],
        ),
        const SizedBox(height: 14),
        _M3Section(
          title: _s.appearanceSection,
          palette: palette,
          children: <Widget>[
            SwitchListTile.adaptive(
              secondary: Icon(
                palette.isDark ? Icons.dark_mode_rounded : Icons.light_mode_rounded,
                color: palette.warning,
              ),
              title: Text(_s.darkMode),
              value: palette.isDark,
              onChanged: (_) => _ctrl.toggleTheme(),
            ),
            ListTile(
              leading: Icon(Icons.translate_rounded, color: palette.info),
              title: Text(_s.languageLabel),
              subtitle: Text(_s.isZh ? '简体中文' : 'English'),
              trailing: TextButton(
                onPressed: _ctrl.toggleLocale,
                child: Text(_s.isZh ? 'EN' : '中'),
              ),
              onTap: _ctrl.toggleLocale,
            ),
          ],
        ),
        const SizedBox(height: 14),
        _M3Section(
          title: _s.supportSection,
          palette: palette,
          children: <Widget>[
            ListTile(
              leading: Icon(Icons.health_and_safety_outlined, color: palette.accent),
              title: Text(_s.diagnosticsTitle),
              trailing: const Icon(Icons.chevron_right_rounded),
              onTap: widget.onOpenDiagnostics,
            ),
            if (widget.showActivityLogEntry)
              ListTile(
                leading: Icon(Icons.receipt_long_rounded, color: palette.textSecondary),
                title: Text(_s.activityTitle),
                subtitle: Text('${snap.activity.length}'),
                trailing: const Icon(Icons.chevron_right_rounded),
                onTap: widget.onOpenActivityLog,
              ),
          ],
        ),
      ],
    );
  }
}

class _M3Section extends StatelessWidget {
  const _M3Section({
    required this.title,
    required this.palette,
    required this.children,
  });

  final String title;
  final PortaPalette palette;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.fromLTRB(4, 0, 4, 8),
          child: Text(
            title,
            style: TextStyle(
              fontSize: 12.5,
              fontWeight: FontWeight.w600,
              color: palette.textMuted,
              letterSpacing: 0.2,
            ),
          ),
        ),
        Material(
          color: palette.surface,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(18),
            side: BorderSide(color: palette.border),
          ),
          clipBehavior: Clip.antiAlias,
          child: Column(
            children: <Widget>[
              for (var i = 0; i < children.length; i++) ...<Widget>[
                if (i > 0)
                  Divider(
                    height: 1,
                    thickness: 1,
                    indent: 56,
                    color: palette.border,
                  ),
                children[i],
              ],
            ],
          ),
        ),
      ],
    );
  }
}
