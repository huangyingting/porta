import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../services/porta_controller.dart';
import '../theme/porta_theme.dart';

/// Custom in-app Profile Share dialog constructing a complete `porta://profile`
/// setup link (including token & fleet metadata) with masked-by-default preview
/// for fast onboarding of secondary phones, tablets, or laptops.
class ShareProfileDialog extends StatefulWidget {
  const ShareProfileDialog({
    super.key,
    required this.controller,
    required this.profile,
  });

  final PortaController controller;
  final PortaProfile profile;

  @override
  State<ShareProfileDialog> createState() => _ShareProfileDialogState();
}

class _ShareProfileDialogState extends State<ShareProfileDialog> {
  String? _fullUri;
  bool _loading = true;
  bool _revealed = false;
  String? _error;

  PortaStrings get _s => widget.controller.strings;

  @override
  void initState() {
    super.initState();
    _prepare();
  }

  Future<void> _prepare() async {
    try {
      final uri = await widget.controller
          .buildShareableProfileUri(widget.profile.id);
      if (!mounted) return;
      setState(() {
        _fullUri = uri;
        _loading = false;
        if (uri == null || uri.isEmpty) {
          _error = _s.t(
            'Access tokens stay isolated inside the privileged desktop service. Share from a mobile/macOS device or your gateway portal.',
            '桌面端访问令牌受系统服务隔离保护，无法直接导出明文链接。请在移动端/macOS 或网关自助页面分享。',
          );
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  static String _maskedPreview(String raw) {
    final uri = Uri.tryParse(raw);
    if (uri == null) return '••••••';
    final filtered = <String, List<String>>{};
    for (final entry in uri.queryParametersAll.entries) {
      final k = entry.key.toLowerCase();
      if (k == 'token' || k == 't' || k == 'manifest_secret') {
        filtered[entry.key] = const <String>['••••••'];
      } else {
        filtered[entry.key] = entry.value;
      }
    }
    return uri.replace(queryParameters: filtered).toString();
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final s = _s;
    final uri = _fullUri;

    return AlertDialog(
      title: Row(
        children: <Widget>[
          Icon(Icons.share_rounded, size: 19, color: palette.accent),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              s.t(
                'Share "${widget.profile.name}"',
                '分享配置“${widget.profile.name}”',
              ),
            ),
          ),
        ],
      ),
      content: SizedBox(
        width: 460,
        child: _loading
            ? const Padding(
                padding: EdgeInsets.symmetric(vertical: 20),
                child: Center(child: CircularProgressIndicator()),
              )
            : _error != null
                ? Text(
                    _error!,
                    style: TextStyle(fontSize: 13, color: palette.danger),
                  )
                : Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        s.t(
                          'This porta://profile link contains your private access token. Share only with your own devices.',
                          '此 porta://profile 链接包含您的私密访问令牌，请仅在自己的设备间安全传递。',
                        ),
                        style: TextStyle(
                          fontSize: 12.5,
                          color: palette.textSecondary,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: palette.surfaceElevated,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: palette.border),
                        ),
                        child: SelectableText(
                          _revealed ? uri! : _maskedPreview(uri!),
                          style: TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 11.5,
                            color: palette.textPrimary,
                          ),
                        ),
                      ),
                      const SizedBox(height: 8),
                      TextButton.icon(
                        onPressed: () =>
                            setState(() => _revealed = !_revealed),
                        icon: Icon(
                          _revealed
                              ? Icons.visibility_off_rounded
                              : Icons.visibility_rounded,
                          size: 16,
                        ),
                        label: Text(
                          _revealed
                              ? s.t('Hide token', '隐藏令牌')
                              : s.t('Reveal full link', '显示完整链接'),
                        ),
                      ),
                    ],
                  ),
      ),
      actions: <Widget>[
        if (uri != null)
          FilledButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: uri));
              if (context.mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text(
                      s.t(
                        'Setup link copied to clipboard',
                        '配置链接已复制到剪贴板',
                      ),
                    ),
                  ),
                );
                Navigator.of(context).pop();
              }
            },
            style: FilledButton.styleFrom(
              backgroundColor: palette.accent,
              foregroundColor: Colors.white,
            ),
            icon: const Icon(Icons.copy_rounded, size: 16),
            label: Text(s.t('Copy setup link', '复制配置链接')),
          ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(s.done),
        ),
      ],
    );
  }
}
