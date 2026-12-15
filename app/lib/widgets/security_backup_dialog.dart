import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../services/porta_controller.dart';
import '../services/profile_backup.dart';
import '../theme/porta_theme.dart';

/// Custom dialog housing App Lock (Biometrics / PIN), passphrase-encrypted
/// `.porta-backup` export/restore, and Android battery optimization guidance.
class SecurityBackupDialog extends StatefulWidget {
  const SecurityBackupDialog({
    super.key,
    required this.controller,
  });

  final PortaController controller;

  @override
  State<SecurityBackupDialog> createState() => _SecurityBackupDialogState();
}

class _SecurityBackupDialogState extends State<SecurityBackupDialog> {
  final TextEditingController _pinCtrl = TextEditingController();
  final TextEditingController _passphraseCtrl = TextEditingController();
  final TextEditingController _importPayloadCtrl = TextEditingController();
  bool _biometricsAvailable = false;
  bool _batteryExempt = true;
  bool _busy = false;
  String? _statusMessage;
  bool _statusIsError = false;

  PortaController get _ctrl => widget.controller;
  PortaStrings get _s => _ctrl.strings;

  @override
  void initState() {
    super.initState();
    _loadCapabilities();
  }

  Future<void> _loadCapabilities() async {
    final bio = await _ctrl.backend.canAuthenticateBiometrics();
    final batt = await _ctrl.backend.isIgnoringBatteryOptimizations();
    if (!mounted) return;
    setState(() {
      _biometricsAvailable = bio;
      _batteryExempt = batt;
    });
  }

  @override
  void dispose() {
    _pinCtrl.dispose();
    _passphraseCtrl.dispose();
    _importPayloadCtrl.dispose();
    super.dispose();
  }

  void _setFeedback(String message, {bool error = false}) {
    if (!mounted) return;
    setState(() {
      _statusMessage = message;
      _statusIsError = error;
    });
  }

  Future<void> _toggleAppLock(bool enable) async {
    setState(() => _busy = true);
    try {
      if (!enable) {
        await _ctrl.disableAppLock();
        _setFeedback(_s.t('App Lock disabled.', '已关闭应用锁。'));
        return;
      }
      final pin = _pinCtrl.text.trim();
      if (!_biometricsAvailable && (pin.length < 4 || pin.length > 12)) {
        _setFeedback(
          _s.t(
            'Enter a 4–12 character PIN to enable App Lock.',
            '请输入 4–12 位 PIN 码以启用应用锁。',
          ),
          error: true,
        );
        return;
      }
      if (pin.isNotEmpty && (pin.length < 4 || pin.length > 12)) {
        _setFeedback(
          _s.t('PIN must be 4–12 characters.', 'PIN 码长度须为 4–12 位。'),
          error: true,
        );
        return;
      }
      await _ctrl.enableAppLock(
        pin: pin.isEmpty ? null : pin,
        useBiometrics: _biometricsAvailable,
      );
      _pinCtrl.clear();
      _setFeedback(_s.t('App Lock enabled.', '已开启应用锁。'));
    } catch (e) {
      _setFeedback(
        _s.t('Could not save App Lock: $e', '无法保存应用锁设置：$e'),
        error: true,
      );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportBackup() async {
    final pass = _passphraseCtrl.text;
    setState(() => _busy = true);
    try {
      final result = await _ctrl.exportEncryptedBackup(pass);
      await Clipboard.setData(ClipboardData(text: result.encoded));
      final baseMsg = result.filePath != null
          ? _s.t(
              'Encrypted backup copied & saved to ${result.filePath}',
              '加密备份已复制到剪贴板并保存至 ${result.filePath}',
            )
          : _s.t(
              'Encrypted backup copied to clipboard.',
              '加密备份已复制到剪贴板。',
            );
      final note = result.includesSecrets
          ? ''
          : _s.t(
              ' (Metadata only — run elevated to include desktop service tokens.)',
              '（仅含配置元数据 — 请以管理员权限运行以包含桌面服务访问令牌。）',
            );
      _setFeedback('$baseMsg$note');
    } on ProfileBackupException catch (e) {
      _setFeedback(e.message, error: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _importBackup() async {
    final pass = _passphraseCtrl.text;
    final payload = _importPayloadCtrl.text;
    setState(() => _busy = true);
    try {
      final imported = await _ctrl.importEncryptedBackup(payload, pass);
      if (imported == 0) {
        _setFeedback(
          _ctrl.errorMessage ??
              _s.t(
                'Backup decrypted, but profiles require access tokens to save.',
                '备份已解密，但保存配置需要包含访问令牌。',
              ),
          error: true,
        );
      } else {
        _importPayloadCtrl.clear();
        _setFeedback(
          _s.t(
            'Restored $imported profile(s) from encrypted backup.',
            '已从加密备份恢复 $imported 个配置。',
          ),
        );
      }
    } on ProfileBackupException catch (e) {
      _setFeedback(e.message, error: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final s = _s;
    final lockEnabled = _ctrl.appLockEnabled;

    return AlertDialog(
      title: Row(
        children: <Widget>[
          Icon(Icons.shield_outlined, size: 20, color: palette.accent),
          const SizedBox(width: 8),
          Expanded(child: Text(s.toolsTitle)),
        ],
      ),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              if (_ctrl.backend.supportsBatteryOptimization) ...<Widget>[
                _SectionCard(
                  palette: palette,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Row(
                        children: <Widget>[
                          Icon(
                            _batteryExempt
                                ? Icons.battery_charging_full_rounded
                                : Icons.battery_alert_rounded,
                            size: 18,
                            color: _batteryExempt
                                ? palette.accent
                                : palette.warning,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              s.batteryOptTitle,
                              style: TextStyle(
                                fontSize: 13.5,
                                fontWeight: FontWeight.w600,
                                color: palette.textPrimary,
                              ),
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(
                        _batteryExempt
                            ? s.batteryOptExempt
                            : s.batteryOptRestricted,
                        style: TextStyle(
                          fontSize: 12,
                          color: palette.textSecondary,
                        ),
                      ),
                      if (!_batteryExempt) ...<Widget>[
                        const SizedBox(height: 8),
                        OutlinedButton.icon(
                          onPressed: _busy
                              ? null
                              : () async {
                                  await _ctrl.backend
                                      .requestIgnoreBatteryOptimizations();
                                  await _loadCapabilities();
                                },
                          icon: const Icon(Icons.bolt_rounded, size: 16),
                          label: Text(s.allowUnrestricted),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 12),
              ],
              _SectionCard(
                palette: palette,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    SwitchListTile.adaptive(
                      contentPadding: EdgeInsets.zero,
                      title: Text(
                        s.appLockTitle,
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      subtitle: Text(
                        s.appLockSubtitle,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: palette.textMuted,
                        ),
                      ),
                      value: lockEnabled,
                      activeTrackColor: palette.accent,
                      onChanged: _busy ? null : _toggleAppLock,
                    ),
                    if (!lockEnabled) ...<Widget>[
                      const SizedBox(height: 6),
                      TextField(
                        controller: _pinCtrl,
                        obscureText: true,
                        keyboardType: TextInputType.number,
                        decoration: InputDecoration(
                          labelText: s.enterPinHint,
                          isDense: true,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SectionCard(
                palette: palette,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      s.backupTitle,
                      style: TextStyle(
                        fontSize: 13.5,
                        fontWeight: FontWeight.w600,
                        color: palette.textPrimary,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      s.backupSubtitle,
                      style: TextStyle(
                        fontSize: 11.5,
                        color: palette.textSecondary,
                      ),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      controller: _passphraseCtrl,
                      obscureText: true,
                      decoration: InputDecoration(
                        labelText: s.passphraseLabel,
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: _importPayloadCtrl,
                      maxLines: 3,
                      minLines: 2,
                      decoration: InputDecoration(
                        labelText: s.backupDataLabel,
                        hintText: '{"format":"porta-backup", ...}',
                        isDense: true,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: <Widget>[
                        OutlinedButton.icon(
                          onPressed: _busy ? null : _exportBackup,
                          icon: const Icon(Icons.upload_rounded, size: 16),
                          label: Text(s.exportBackup),
                        ),
                        FilledButton.icon(
                          onPressed: _busy ? null : _importBackup,
                          style: FilledButton.styleFrom(
                            backgroundColor: palette.accent,
                            foregroundColor: Colors.white,
                          ),
                          icon: const Icon(Icons.download_rounded, size: 16),
                          label: Text(s.importBackup),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
              if (_statusMessage != null) ...<Widget>[
                const SizedBox(height: 10),
                Text(
                  _statusMessage!,
                  style: TextStyle(
                    fontSize: 12,
                    color: _statusIsError ? palette.danger : palette.accent,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        FilledButton(
          onPressed: () => Navigator.of(context).pop(),
          style: FilledButton.styleFrom(
            backgroundColor: palette.accent,
            foregroundColor: Colors.white,
          ),
          child: Text(s.done),
        ),
      ],
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({required this.palette, required this.child});

  final PortaPalette palette;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: palette.surfaceElevated,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: palette.border),
      ),
      child: child,
    );
  }
}
