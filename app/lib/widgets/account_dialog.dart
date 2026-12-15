import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../services/account_service.dart';
import '../services/porta_controller.dart';
import '../theme/porta_theme.dart';

/// Custom in-app self-service Account & Enrolled Devices view allowing users
/// to inspect quota/expiry and forget unused devices without opening a browser.
/// Renders as a full-screen pushed page on mobile (`asPage: true`) and as a
/// centered dialog on wide desktop viewports.
class AccountDialog extends StatefulWidget {
  const AccountDialog({
    super.key,
    required this.controller,
    required this.profile,
    this.asPage = false,
    this.useCupertino = false,
  });

  final PortaController controller;
  final PortaProfile profile;
  final bool asPage;
  final bool useCupertino;

  @override
  State<AccountDialog> createState() => _AccountDialogState();
}

class _AccountDialogState extends State<AccountDialog> {
  AccountOverview? _overview;
  bool _loading = true;
  bool _mutating = false;
  String? _error;

  PortaStrings get _s => widget.controller.strings;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final info = await widget.controller.fetchAccountOverview(widget.profile);
      if (!mounted) return;
      setState(() {
        _overview = info;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  Future<void> _confirmForget(EnrolledDeviceInfo device) async {
    final s = _s;
    final palette = PortaPalette.of(context);
    final bodyText = s.t(
      'Remove "${device.name}" (${device.id}) from your account? Its active sessions will disconnect immediately to free up a device slot.',
      '确定从账户移除设备“${device.name}”（${device.id}）吗？该设备当前会话将立即断开并释放一个设备名额。',
    );
    final bool? ok;
    if (widget.useCupertino) {
      ok = await showCupertinoDialog<bool>(
        context: context,
        builder: (ctx) => CupertinoAlertDialog(
          title: Text(s.t('Forget device', '移除设备')),
          content: Text(bodyText),
          actions: <Widget>[
            CupertinoDialogAction(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(s.cancel),
            ),
            CupertinoDialogAction(
              isDestructiveAction: true,
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(s.t('Forget', '移除')),
            ),
          ],
        ),
      );
    } else {
      ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(s.t('Forget device', '移除设备')),
          content: Text(bodyText),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(s.cancel),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              style: FilledButton.styleFrom(
                backgroundColor: palette.danger,
                foregroundColor: Colors.white,
              ),
              child: Text(s.t('Forget', '移除')),
            ),
          ],
        ),
      );
    }
    if (ok != true || !mounted) return;
    setState(() {
      _mutating = true;
      _error = null;
    });
    try {
      await widget.controller.forgetEnrolledDevice(widget.profile, device.id);
      await _load();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
      });
    } finally {
      if (mounted) setState(() => _mutating = false);
    }
  }

  Widget _buildBody(PortaPalette palette, PortaStrings s, AccountOverview? info) {
    if (_loading && info == null) {
      return Center(
        heightFactor: widget.asPage ? null : 1.0,
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 28),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              CircularProgressIndicator(color: palette.accent),
              const SizedBox(height: 12),
              Text(
                s.t('Loading account status…', '正在加载账户状态…'),
                style: TextStyle(fontSize: 13, color: palette.textSecondary),
              ),
            ],
          ),
        ),
      );
    }
    return SingleChildScrollView(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (_error != null) ...<Widget>[
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              margin: const EdgeInsets.only(bottom: 10),
              decoration: BoxDecoration(
                color: palette.danger.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(
                  color: palette.danger.withValues(alpha: 0.4),
                ),
              ),
              child: Text(
                _error!,
                style: TextStyle(fontSize: 12, color: palette.danger),
              ),
            ),
          ],
          if (info != null) ...<Widget>[
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: palette.surfaceElevated,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: palette.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: Text(
                          info.name.isNotEmpty
                              ? info.name
                              : widget.profile.name,
                          style: TextStyle(
                            fontSize: 14.5,
                            fontWeight: FontWeight.w700,
                            color: palette.textPrimary,
                          ),
                        ),
                      ),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 2,
                        ),
                        decoration: BoxDecoration(
                          color: (info.enabled && info.status == 'active'
                                  ? palette.accent
                                  : palette.danger)
                              .withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          info.enabled ? info.status : 'disabled',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                            color: info.enabled && info.status == 'active'
                                ? palette.accent
                                : palette.danger,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 12,
                    runSpacing: 4,
                    children: <Widget>[
                      Text(
                        s.t(
                          'Devices: ${info.deviceCount} / ${info.maxDevices}',
                          '设备名额：${info.deviceCount} / ${info.maxDevices}',
                        ),
                        style: TextStyle(
                          fontSize: 12,
                          color: palette.textSecondary,
                        ),
                      ),
                      if (info.monthlyQuotaBytes > 0)
                        Text(
                          '${s.quotaLabel}: ${formatBytes(info.quotaUsedBytes)} / ${formatBytes(info.monthlyQuotaBytes)}',
                          style: TextStyle(
                            fontSize: 12,
                            color: palette.textSecondary,
                          ),
                        ),
                      if (info.rateLimitKbps > 0)
                        Text(
                          '${s.speedLimitLabel}: ${(info.rateLimitKbps / 1000).toStringAsFixed(1)} Mbps',
                          style: TextStyle(
                            fontSize: 12,
                            color: palette.textSecondary,
                          ),
                        ),
                      if (info.expiresAt.isNotEmpty)
                        Text(
                          '${s.expiresLabel}: ${info.expiresAt.split('T').first}',
                          style: TextStyle(
                            fontSize: 12,
                            color: palette.textSecondary,
                          ),
                        ),
                    ],
                  ),
                  if (info.monthlyQuotaBytes > 0) ...<Widget>[
                    const SizedBox(height: 8),
                    ClipRRect(
                      borderRadius: BorderRadius.circular(999),
                      child: LinearProgressIndicator(
                        value: (info.quotaUsedBytes / info.monthlyQuotaBytes)
                            .clamp(0.0, 1.0),
                        minHeight: 6,
                        backgroundColor: palette.border,
                        color: info.quotaUsedBytes >= info.monthlyQuotaBytes
                            ? palette.danger
                            : palette.accent,
                      ),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(height: 12),
            Text(
              s.t('Enrolled devices', '已注册设备'),
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w700,
                color: palette.textSecondary,
              ),
            ),
            const SizedBox(height: 6),
            if (info.devices.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 12),
                child: Text(
                  s.t('No devices enrolled yet.', '当前暂无已注册设备。'),
                  style: TextStyle(
                    fontSize: 12.5,
                    color: palette.textMuted,
                  ),
                ),
              )
            else
              for (final dev in info.devices)
                Container(
                  margin: const EdgeInsets.only(bottom: 6),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 8,
                  ),
                  decoration: BoxDecoration(
                    color: palette.surfaceElevated,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: palette.border),
                  ),
                  child: Row(
                    children: <Widget>[
                      Icon(
                        dev.activeSessions > 0
                            ? Icons.devices_rounded
                            : Icons.devices_other_rounded,
                        size: 18,
                        color: dev.activeSessions > 0
                            ? palette.accent
                            : palette.textMuted,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Text(
                              dev.name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: palette.textPrimary,
                              ),
                            ),
                            Text(
                              '${dev.id}${dev.activeSessions > 0 ? ' · Online' : ''}',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 11,
                                color: palette.textMuted,
                              ),
                            ),
                          ],
                        ),
                      ),
                      if (info.canForgetDevices && dev.id != 'forward-proxy')
                        TextButton(
                          onPressed:
                              _mutating ? null : () => _confirmForget(dev),
                          style: TextButton.styleFrom(
                            foregroundColor: palette.danger,
                            visualDensity: VisualDensity.compact,
                          ),
                          child: Text(s.t('Forget', '移除')),
                        ),
                    ],
                  ),
                ),
          ],
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final s = _s;
    final info = _overview;
    final titleText = s.t('Account & Devices', '账户与已注册设备');

    if (widget.asPage) {
      return Scaffold(
        appBar: widget.useCupertino
            ? CupertinoNavigationBar(
                backgroundColor: palette.surface,
                border: Border(
                  bottom: BorderSide(color: palette.border, width: 0.5),
                ),
                middle: Text(
                  titleText,
                  style: TextStyle(color: palette.textPrimary),
                ),
                trailing: CupertinoButton(
                  padding: EdgeInsets.zero,
                  minimumSize: Size.zero,
                  onPressed: _loading || _mutating ? null : _load,
                  child: Icon(
                    CupertinoIcons.refresh,
                    size: 20,
                    color: (_loading || _mutating)
                        ? palette.textMuted
                        : palette.accent,
                  ),
                ),
              )
            : AppBar(
                title: Text(titleText),
                actions: <Widget>[
                  IconButton(
                    tooltip: s.t('Refresh', '刷新'),
                    onPressed: _loading || _mutating ? null : _load,
                    icon: const Icon(Icons.refresh_rounded, size: 20),
                  ),
                ],
              ),
        body: SafeArea(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: _buildBody(palette, s, info),
          ),
        ),
      );
    }

    return AlertDialog(
      title: Row(
        children: <Widget>[
          Icon(Icons.manage_accounts_rounded, size: 20, color: palette.accent),
          const SizedBox(width: 8),
          Expanded(child: Text(titleText)),
          IconButton(
            tooltip: s.t('Refresh', '刷新'),
            onPressed: _loading || _mutating ? null : _load,
            icon: const Icon(Icons.refresh_rounded, size: 18),
            visualDensity: VisualDensity.compact,
          ),
        ],
      ),
      content: SizedBox(
        width: 480,
        child: _buildBody(palette, s, info),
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
