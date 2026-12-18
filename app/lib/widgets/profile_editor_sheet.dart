import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../theme/porta_theme.dart';
import 'porta_select_field.dart';

class ProfileEditorSheet extends StatefulWidget {
  const ProfileEditorSheet({
    super.key,
    required this.strings,
    required this.supportsConnectAtLogin,
    required this.supportsQrScan,
    this.supportsPerAppSplitTunnel = false,
    this.supportsTrustedWifiSsids = false,
    this.supportsStrictLeakGuard = false,
    this.isIOS = false,
    this.supportsBrowserFingerprint = true,
    this.supportsLocalProxy = false,
    this.asDialog = false,
    this.asPage = false,
    this.initialProfileUri,
    required this.onScanQr,
    this.onListInstalledApps,
    required this.onSave,
    this.getError,
    this.existing,
  });

  final PortaStrings strings;
  final bool supportsConnectAtLogin;
  final bool supportsQrScan;
  final bool supportsPerAppSplitTunnel;
  final bool supportsTrustedWifiSsids;
  final bool supportsStrictLeakGuard;
  final bool isIOS;
  final bool supportsBrowserFingerprint;
  final bool supportsLocalProxy;
  final bool asDialog;
  final bool asPage;
  final String? initialProfileUri;
  final Future<String?> Function() onScanQr;
  final Future<List<InstalledAppInfo>> Function()? onListInstalledApps;
  final Future<bool> Function(ProfileDraft draft) onSave;
  final String? Function()? getError;
  final PortaProfile? existing;

  @override
  State<ProfileEditorSheet> createState() => _ProfileEditorSheetState();
}

class _ProfileEditorSheetState extends State<ProfileEditorSheet> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _quickUriCtrl;
  late final TextEditingController _nameCtrl;
  late final TextEditingController _serverCtrl;
  late final TextEditingController _tokenCtrl;
  late final TextEditingController _backupsCtrl;
  late final TextEditingController _relayCtrl;
  late final TextEditingController _echConfigCtrl;
  late final TextEditingController _excludeRoutesCtrl;
  late final TextEditingController _excludeDomainsCtrl;
  late final TextEditingController _trustedWifiSsidsCtrl;
  late final TextEditingController _localProxyCtrl;

  String _transport = 'auto';
  String _browser = 'auto';
  String _evasion = 'auto';
  String _tlsEch = 'auto';
  String _appMode = 'all';
  String _onDemandMode = 'off';
  final Set<String> _selectedApps = <String>{};
  bool _allowLan = false;
  bool _bypassChina = false;
  bool _connectAtLogin = false;
  bool _strictLeakGuard = true;
  bool _obscureToken = true;
  bool _showAdvanced = false;
  bool _saving = false;
  bool _quickUriSynced = false;
  String? _importedProfileUri;
  String? _quickFeedback;
  String? _saveError;

  static String _redactProfileUri(String raw) {
    final uri = Uri.tryParse(raw.trim());
    if (uri == null || !raw.trim().toLowerCase().startsWith('porta://')) {
      return raw;
    }
    final filtered = <String, List<String>>{};
    for (final entry in uri.queryParametersAll.entries) {
      final key = entry.key.toLowerCase();
      if (key == 'token' ||
          key == 't' ||
          key == 'manifest_secret' ||
          key == 'manifestsecret') {
        filtered[entry.key] = const <String>['••••••'];
      } else {
        filtered[entry.key] = entry.value;
      }
    }
    return uri.replace(queryParameters: filtered).toString();
  }

  bool get _isEdit => widget.existing != null;

  @override
  void initState() {
    super.initState();
    final existing = widget.existing;
    _quickUriCtrl = TextEditingController();
    _nameCtrl = TextEditingController(text: existing?.name ?? '');
    _serverCtrl = TextEditingController(text: existing?.serverUrl ?? '');
    _tokenCtrl = TextEditingController();
    _backupsCtrl = TextEditingController(
      text: existing?.backupServers.join('\n') ?? '',
    );
    _relayCtrl = TextEditingController(text: existing?.relay ?? '');
    _echConfigCtrl = TextEditingController(text: existing?.echConfig ?? '');
    _excludeRoutesCtrl = TextEditingController(
      text: existing?.excludeRoutes.join('\n') ?? '',
    );
    _excludeDomainsCtrl = TextEditingController(
      text: existing?.excludeDomains.join('\n') ?? '',
    );
    _trustedWifiSsidsCtrl = TextEditingController(
      text: existing?.trustedWifiSsids.join('\n') ?? '',
    );
    _localProxyCtrl = TextEditingController(text: existing?.localProxy ?? '');
    _transport = normalizeTransport(existing?.transport ?? 'auto');
    _browser = normalizeBrowser(existing?.browser ?? 'auto');
    _evasion = normalizeEvasion(existing?.evasion ?? 'auto');
    _tlsEch = normalizeTlsEch(existing?.tlsEch ?? 'auto');
    _appMode = normalizeAppMode(existing?.appMode ?? 'all');
    if (existing != null) {
      _selectedApps.addAll(existing.apps);
    }
    _allowLan = existing?.allowLan ?? false;
    _bypassChina = existing?.bypassChina ?? false;
    _connectAtLogin = existing?.connectAtLogin ?? false;
    _strictLeakGuard = existing?.strictLeakGuard ?? true;
    final rawOnDemand = normalizeOnDemandMode(existing?.onDemandMode ?? '');
    _onDemandMode = rawOnDemand.isNotEmpty
        ? rawOnDemand
        : (_connectAtLogin ? 'always' : 'off');
    _showAdvanced = (existing?.backupServers.isNotEmpty ?? false) ||
        (existing?.relay.isNotEmpty ?? false) ||
        (existing?.echConfig.isNotEmpty ?? false) ||
        (existing?.excludeRoutes.isNotEmpty ?? false) ||
        (existing?.excludeDomains.isNotEmpty ?? false) ||
        (existing?.trustedWifiSsids.isNotEmpty ?? false) ||
        (existing?.localProxy.isNotEmpty ?? false) ||
        !_strictLeakGuard ||
        (_onDemandMode != 'off' && _onDemandMode != 'always') ||
        _appMode != 'all' ||
        _selectedApps.isNotEmpty ||
        _evasion != 'auto' ||
        _tlsEch != 'auto' ||
        _bypassChina ||
        _allowLan;
    final initialUri = widget.initialProfileUri?.trim();
    if (existing == null && initialUri != null && initialUri.isNotEmpty) {
      _applyProfileUriInitial(initialUri);
    }
  }

  bool _hasImportedAdvancedOptions(ParsedProfileUri parsed) {
    return parsed.backupServers.isNotEmpty ||
        parsed.relay.isNotEmpty ||
        parsed.echConfig.isNotEmpty ||
        parsed.excludeRoutes.isNotEmpty ||
        parsed.excludeDomains.isNotEmpty ||
        parsed.allowLan ||
        parsed.bypassChina ||
        (parsed.evasion.isNotEmpty && normalizeEvasion(parsed.evasion) != 'auto') ||
        (parsed.tlsEch.isNotEmpty && normalizeTlsEch(parsed.tlsEch) != 'auto');
  }

  void _applyProfileUriInitial(String raw) {
    final parsed = ParsedProfileUri.tryParse(raw);
    if (parsed == null) return;
    if (parsed.name.isNotEmpty) _nameCtrl.text = parsed.name;
    _importedProfileUri = raw;
    _quickUriCtrl.text = _redactProfileUri(raw);
    _serverCtrl.text = parsed.serverUrl.isNotEmpty
        ? parsed.serverUrl
        : (parsed.manifestSources.isNotEmpty ? parsed.manifestSources.first : '');
    _tokenCtrl.text = parsed.token;
    _backupsCtrl.text = parsed.backupServers.join('\n');
    _relayCtrl.text = parsed.relay;
    _transport = normalizeTransport(parsed.transport);
    _allowLan = parsed.allowLan;
    _bypassChina = parsed.bypassChina;
    _evasion = parsed.evasion.isEmpty ? 'auto' : normalizeEvasion(parsed.evasion);
    _tlsEch = parsed.tlsEch.isEmpty ? 'auto' : normalizeTlsEch(parsed.tlsEch);
    _echConfigCtrl.text = parsed.echConfig;
    _excludeRoutesCtrl.text = parsed.excludeRoutes.join('\n');
    _excludeDomainsCtrl.text = parsed.excludeDomains.join('\n');
    if (_hasImportedAdvancedOptions(parsed)) {
      _showAdvanced = true;
    }
    _quickUriSynced = true;
    _quickFeedback = widget.strings.t(
      'Profile link parsed — tap Save Profile to finish.',
      '已解析配置链接，点击“保存配置”完成导入。',
    );
  }

  @override
  void dispose() {
    _quickUriCtrl.dispose();
    _nameCtrl.dispose();
    _serverCtrl.dispose();
    _tokenCtrl.dispose();
    _backupsCtrl.dispose();
    _relayCtrl.dispose();
    _echConfigCtrl.dispose();
    _excludeRoutesCtrl.dispose();
    _excludeDomainsCtrl.dispose();
    _trustedWifiSsidsCtrl.dispose();
    _localProxyCtrl.dispose();
    super.dispose();
  }

  void _applyProfileUri(String raw) {
    final parsed = ParsedProfileUri.tryParse(raw);
    if (parsed == null) {
      setState(() {
        _quickFeedback = widget.strings.t(
          'Expected a porta://profile?... link.',
          '请输入有效的 porta://profile?... 链接。',
        );
      });
      return;
    }
    setState(() {
      if (parsed.name.isNotEmpty) _nameCtrl.text = parsed.name;
      // Keep the full secret-bearing URI in state for native import, while
      // showing only a redacted link / clean endpoint in visible text fields.
      _importedProfileUri = raw.trim();
      _quickUriCtrl.text = _redactProfileUri(raw.trim());
      _serverCtrl.text = parsed.serverUrl.isNotEmpty
          ? parsed.serverUrl
          : (parsed.manifestSources.isNotEmpty ? parsed.manifestSources.first : '');
      _tokenCtrl.text = parsed.token;
      _backupsCtrl.text = parsed.backupServers.join('\n');
      _relayCtrl.text = parsed.relay;
      _transport = normalizeTransport(parsed.transport);
      _allowLan = parsed.allowLan;
      _bypassChina = parsed.bypassChina;
      _evasion = parsed.evasion.isEmpty ? 'auto' : normalizeEvasion(parsed.evasion);
      _tlsEch = parsed.tlsEch.isEmpty ? 'auto' : normalizeTlsEch(parsed.tlsEch);
      _echConfigCtrl.text = parsed.echConfig;
      _excludeRoutesCtrl.text = parsed.excludeRoutes.join('\n');
      _excludeDomainsCtrl.text = parsed.excludeDomains.join('\n');
      if (_hasImportedAdvancedOptions(parsed)) {
        _showAdvanced = true;
      }
      _quickUriSynced = true;
      _saveError = null;
      _quickFeedback = widget.strings.t(
        'Profile link parsed — tap Save Profile to finish.',
        '已解析配置链接，点击“保存配置”完成导入。',
      );
    });
  }

  Future<void> _pasteQuickUri() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (!mounted) return;
    final text = data?.text?.trim() ?? '';
    if (text.isEmpty) return;
    _applyProfileUri(text);
  }

  Future<void> _handleScanQr() async {
    final scanned = await widget.onScanQr();
    if (scanned == null || scanned.trim().isEmpty || !mounted) return;
    _applyProfileUri(scanned.trim());
  }

  Future<void> _openAppPicker() async {
    final loader = widget.onListInstalledApps;
    final installed = loader != null
        ? await loader()
        : const <InstalledAppInfo>[];
    if (!mounted) return;
    final Set<String>? picked;
    if (widget.asPage || !widget.asDialog) {
      Widget pageBuilder(BuildContext _) => _AppPickerDialog(
            strings: widget.strings,
            installedApps: installed,
            initialSelected: _selectedApps,
            appMode: _appMode,
            asPage: true,
            useCupertino: widget.isIOS,
          );
      picked = await Navigator.of(context).push<Set<String>>(
        widget.isIOS
            ? CupertinoPageRoute<Set<String>>(builder: pageBuilder)
            : MaterialPageRoute<Set<String>>(builder: pageBuilder),
      );
    } else {
      picked = await showDialog<Set<String>>(
        context: context,
        builder: (ctx) => _AppPickerDialog(
          strings: widget.strings,
          installedApps: installed,
          initialSelected: _selectedApps,
          appMode: _appMode,
        ),
      );
    }
    if (picked != null && mounted) {
      setState(() {
        _selectedApps
          ..clear()
          ..addAll(picked!);
      });
    }
  }

  Future<void> _submit() async {
    if (!(_formKey.currentState?.validate() ?? false)) return;
    if (widget.supportsLocalProxy) {
      final rawProxy = _localProxyCtrl.text.trim();
      if (rawProxy.isNotEmpty) {
        final s = widget.strings;
        String? proxyError;
        if (!isValidLocalProxyAddr(rawProxy)) {
          proxyError = s.t(
            'Enter IP:PORT (port 1024-65535, e.g. 127.0.0.1:1080) or port number.',
            '请输入 IP:端口（端口 1024-65535，如 127.0.0.1:1080）或端口号。',
          );
        } else if (!isLoopbackLocalProxyAddr(rawProxy) && !_allowLan) {
          proxyError = s.t(
            'Enable "Allow Local Network (LAN)" before binding a non-loopback proxy address.',
            '绑定非回环代理地址前请先开启「允许局域网设备访问 (LAN)」。',
          );
        }
        if (proxyError != null) {
          setState(() {
            _showAdvanced = true;
            _saveError = proxyError;
          });
          return;
        }
      }
    }
    setState(() {
      _saving = true;
      _saveError = null;
    });
    final backups = _backupsCtrl.text
        .split(RegExp(r'[\r\n,]+'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    final excludeRoutes = _excludeRoutesCtrl.text
        .split(RegExp(r'[\r\n,]+'))
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList(growable: false);
    final excludeDomains = _excludeDomainsCtrl.text
        .split(RegExp(r'[\r\n,]+'))
        .map((s) => normalizeExcludeDomain(s) ?? s.trim())
        .where((s) => s.isNotEmpty)
        .toList(growable: false);

    final name = _nameCtrl.text.trim();
    final token = _tokenCtrl.text.trim();
    final relay = _relayCtrl.text.trim();
    final echConfig = _echConfigCtrl.text.trim();
    final rawServer = _serverCtrl.text.trim();
    final isRawPastedPortaUri =
        !_quickUriSynced && !_isEdit && rawServer.toLowerCase().startsWith('porta://');
    final baseUri = _importedProfileUri ?? rawServer;
    final serverUrl = (_quickUriSynced || _isEdit) && baseUri.toLowerCase().startsWith('porta://')
        ? ParsedProfileUri.syncFormOverrides(
            baseUri,
            name: name,
            backupServers: backups,
            transport: _transport,
            token: token,
            allowLan: _allowLan,
            bypassChina: _bypassChina,
            relay: relay,
            browser: _browser,
            evasion: _evasion,
            tlsEch: _tlsEch,
            echConfig: echConfig,
            excludeRoutes: excludeRoutes,
            excludeDomains: excludeDomains,
          )
        : rawServer;

    final draft = ProfileDraft(
      id: widget.existing?.id ?? '',
      name: name,
      serverUrl: serverUrl,
      backupServers: backups,
      transport: _transport,
      token: token,
      allowLan: _allowLan,
      connectAtLogin: _connectAtLogin,
      bypassChina: isRawPastedPortaUri && !_bypassChina ? null : _bypassChina,
      relay: relay,
      browser: _browser,
      evasion: _evasion,
      tlsEch: _tlsEch,
      echConfig: echConfig,
      excludeRoutes:
          isRawPastedPortaUri && excludeRoutes.isEmpty ? null : excludeRoutes,
      excludeDomains:
          isRawPastedPortaUri && excludeDomains.isEmpty ? null : excludeDomains,
      trustedWifiSsids: widget.supportsTrustedWifiSsids
          ? _trustedWifiSsidsCtrl.text
              .split(RegExp(r'[\r\n]+'))
              .map((s) => s.trim())
              .where((s) => s.isNotEmpty)
              .toSet()
              .toList(growable: false)
          : null,
      strictLeakGuard:
          widget.supportsStrictLeakGuard ? _strictLeakGuard : null,
      onDemandMode: widget.supportsTrustedWifiSsids ? _onDemandMode : null,
      localProxy: widget.supportsLocalProxy ? _localProxyCtrl.text.trim() : null,
      appMode: widget.supportsPerAppSplitTunnel ? _appMode : null,
      apps: widget.supportsPerAppSplitTunnel
          ? (_selectedApps.toList()..sort())
          : null,
    );

    final ok = await widget.onSave(draft);
    if (!mounted) return;
    setState(() {
      _saving = false;
      _saveError = ok
          ? null
          : (widget.getError?.call() ??
              widget.strings.t(
                'Could not save profile. Check the server URL and token.',
                '保存配置失败，请检查服务器地址和访问令牌。',
              ));
    });
    if (ok) {
      Navigator.of(context).pop(true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final s = widget.strings;
    final bottomInset = (widget.asDialog || widget.asPage)
        ? 0.0
        : MediaQuery.of(context).viewInsets.bottom;

    final formBody = SingleChildScrollView(
      padding: widget.asPage
          ? const EdgeInsets.fromLTRB(16, 12, 16, 24)
          : EdgeInsets.zero,
      child: Form(
        key: _formKey,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            if (!widget.asDialog && !widget.asPage) ...<Widget>[
              Center(
                child: Container(
                  width: 36,
                  height: 4,
                  decoration: BoxDecoration(
                    color: palette.borderStrong,
                    borderRadius: BorderRadius.circular(999),
                  ),
                ),
              ),
              const SizedBox(height: 14),
            ],
            if (!widget.asPage)
              Row(
                children: <Widget>[
                  Expanded(
                    child: Text(
                      _isEdit ? s.editProfile : s.addProfile,
                      style: TextStyle(
                        fontSize: 18,
                        fontWeight: FontWeight.w700,
                        color: palette.textPrimary,
                      ),
                    ),
                  ),
                  if (widget.supportsQrScan)
                    TextButton.icon(
                      onPressed: _handleScanQr,
                      icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                      label: Text(s.scanQr),
                    ),
                  if (widget.asDialog)
                    IconButton(
                      tooltip: s.cancel,
                      onPressed: _saving
                          ? null
                          : () => Navigator.of(context).pop(false),
                      icon: Icon(
                        Icons.close_rounded,
                        size: 20,
                        color: palette.textSecondary,
                      ),
                      visualDensity: VisualDensity.compact,
                    ),
                ],
              ),
              const SizedBox(height: 12),
              if (!_isEdit) ...<Widget>[
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: palette.surfaceElevated,
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(color: palette.border),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        s.quickSetup,
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: palette.accent,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Row(
                        children: <Widget>[
                          Expanded(
                            child: TextField(
                              controller: _quickUriCtrl,
                              style: const TextStyle(fontSize: 13),
                              decoration: InputDecoration(
                                hintText: s.quickSetupHint,
                                isDense: true,
                              ),
                              onSubmitted: _applyProfileUri,
                            ),
                          ),
                          const SizedBox(width: 8),
                          IconButton(
                            tooltip: 'Paste',
                            onPressed: _pasteQuickUri,
                            icon: const Icon(Icons.content_paste_rounded, size: 18),
                          ),
                          FilledButton(
                            onPressed: () => _applyProfileUri(_quickUriCtrl.text),
                            style: FilledButton.styleFrom(
                              backgroundColor: palette.accent,
                              foregroundColor: Colors.white,
                              padding: const EdgeInsets.symmetric(horizontal: 12),
                            ),
                            child: Text(s.applyLink),
                          ),
                        ],
                      ),
                      if (_quickFeedback != null) ...<Widget>[
                        const SizedBox(height: 6),
                        Text(
                          _quickFeedback!,
                          style: TextStyle(fontSize: 11.5, color: palette.textSecondary),
                        ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 14),
              ],
              TextFormField(
                controller: _nameCtrl,
                decoration: InputDecoration(labelText: s.profileName),
                validator: (v) =>
                    (v == null || v.trim().isEmpty) ? s.t('Required', '必填项') : null,
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _serverCtrl,
                decoration: InputDecoration(labelText: s.serverUrl),
                onChanged: (_) {
                  if (_importedProfileUri != null) {
                    setState(() {
                      _importedProfileUri = null;
                      _quickUriSynced = false;
                    });
                  }
                },
                validator: (v) {
                  final text = v?.trim() ?? '';
                  if (text.isEmpty &&
                      _importedProfileUri == null &&
                      (widget.existing?.manifestSources.isEmpty ?? true)) {
                    return s.t('Enter a gateway URL or porta://profile link', '请输入网关地址或 porta://profile 链接');
                  }
                  return null;
                },
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _tokenCtrl,
                obscureText: _obscureToken,
                decoration: InputDecoration(
                  labelText: s.token,
                  hintText: _isEdit ? s.tokenPlaceholderEdit : null,
                  suffixIcon: IconButton(
                    onPressed: () => setState(() => _obscureToken = !_obscureToken),
                    icon: Icon(
                      _obscureToken
                          ? Icons.visibility_rounded
                          : Icons.visibility_off_rounded,
                      size: 18,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              PortaSelectField<String>(
                key: ValueKey<String>('transport-$_transport'),
                label: s.transport,
                value: _transport,
                cancelLabel: s.cancel,
                useCupertino: widget.isIOS,
                usePopupMenu: widget.asDialog,
                options: <PortaSelectOption<String>>[
                  PortaSelectOption<String>(
                    value: 'auto',
                    label: s.transportAuto,
                    subtitle: s.t(
                      'Fastest automatic failover across QUIC, H2 & WS',
                      '自动在 QUIC、HTTP/2 与 WebSocket 间择优切换',
                    ),
                  ),
                  PortaSelectOption<String>(
                    value: 'prefer-h2',
                    label: s.transportPreferH2,
                    subtitle: s.t(
                      'Best when ISP throttles UDP / QUIC',
                      '运营商限速或封锁 UDP 时优先使用',
                    ),
                  ),
                  PortaSelectOption<String>(value: 'h3', label: s.transportH3),
                  PortaSelectOption<String>(value: 'h2', label: s.transportH2),
                  PortaSelectOption<String>(value: 'ws', label: s.transportWs),
                ],
                onChanged: (v) => setState(() => _transport = v),
              ),
              const SizedBox(height: 10),
              InkWell(
                borderRadius: BorderRadius.circular(10),
                onTap: () => setState(() => _showAdvanced = !_showAdvanced),
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: Row(
                    children: <Widget>[
                      Icon(
                        _showAdvanced
                            ? Icons.expand_less_rounded
                            : Icons.expand_more_rounded,
                        size: 20,
                        color: palette.textSecondary,
                      ),
                      const SizedBox(width: 6),
                      Text(
                        s.advancedSection,
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                          color: palette.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (_showAdvanced) ...<Widget>[
                const SizedBox(height: 8),
                TextFormField(
                  controller: _backupsCtrl,
                  maxLines: 3,
                  minLines: 2,
                  decoration: InputDecoration(labelText: s.backupServers),
                ),
                const SizedBox(height: 12),
                TextFormField(
                  controller: _relayCtrl,
                  decoration: InputDecoration(labelText: s.relay),
                ),
                if (widget.supportsBrowserFingerprint) ...<Widget>[
                  const SizedBox(height: 12),
                  PortaSelectField<String>(
                    key: ValueKey<String>('browser-$_browser'),
                    label: s.browserProfile,
                    value: _browser,
                    cancelLabel: s.cancel,
                    useCupertino: widget.isIOS,
                    usePopupMenu: widget.asDialog,
                    options: const <PortaSelectOption<String>>[
                      PortaSelectOption<String>(value: 'auto', label: 'Auto'),
                      PortaSelectOption<String>(value: 'chrome', label: 'Chrome'),
                      PortaSelectOption<String>(value: 'edge', label: 'Edge'),
                      PortaSelectOption<String>(value: 'firefox', label: 'Firefox'),
                    ],
                    onChanged: (v) => setState(() => _browser = v),
                  ),
                ],
                const SizedBox(height: 12),
                PortaSelectField<String>(
                  key: ValueKey<String>('evasion-$_evasion'),
                  label: s.evasionMode,
                  value: _evasion,
                  cancelLabel: s.cancel,
                  useCupertino: widget.isIOS,
                  usePopupMenu: widget.asDialog,
                  options: <PortaSelectOption<String>>[
                    PortaSelectOption<String>(value: 'auto', label: s.evasionAuto),
                    PortaSelectOption<String>(
                      value: 'aggressive',
                      label: s.evasionAggressive,
                    ),
                    PortaSelectOption<String>(value: 'off', label: s.evasionOff),
                    if (_evasion == 'custom')
                      PortaSelectOption<String>(
                        value: 'custom',
                        label: s.evasionCustom,
                      ),
                  ],
                  onChanged: (v) => setState(() => _evasion = v),
                ),
                const SizedBox(height: 12),
                PortaSelectField<String>(
                  key: ValueKey<String>('tls-ech-$_tlsEch'),
                  label: s.tlsEchMode,
                  value: _tlsEch,
                  cancelLabel: s.cancel,
                  useCupertino: widget.isIOS,
                  usePopupMenu: widget.asDialog,
                  options: <PortaSelectOption<String>>[
                    PortaSelectOption<String>(value: 'auto', label: s.tlsEchAuto),
                    PortaSelectOption<String>(
                      value: 'require',
                      label: s.tlsEchRequire,
                    ),
                    PortaSelectOption<String>(value: 'off', label: s.tlsEchOff),
                  ],
                  onChanged: (v) => setState(() => _tlsEch = v),
                ),
                const SizedBox(height: 12),
                TextFormField(
                  controller: _echConfigCtrl,
                  decoration: InputDecoration(
                    labelText: s.echConfigLabel,
                    hintText: s.echConfigHint,
                  ),
                ),
                const SizedBox(height: 12),
                TextFormField(
                  controller: _excludeRoutesCtrl,
                  maxLines: 3,
                  minLines: 2,
                  decoration: InputDecoration(
                    labelText: s.excludeRoutesLabel,
                    hintText: s.excludeRoutesHint,
                  ),
                  validator: (val) {
                    if (val == null || val.trim().isEmpty) return null;
                    final items = val
                        .split(RegExp(r'[\r\n,]+'))
                        .map((e) => e.trim())
                        .where((e) => e.isNotEmpty);
                    for (final item in items) {
                      if (!isValidExcludeCidr(item)) {
                        return s.t(
                          'Invalid CIDR: $item',
                          '无效网段：$item',
                        );
                      }
                    }
                    return null;
                  },
                ),
                const SizedBox(height: 12),
                TextFormField(
                  controller: _excludeDomainsCtrl,
                  maxLines: 3,
                  minLines: 2,
                  decoration: InputDecoration(
                    labelText: s.excludeDomainsLabel,
                    hintText: s.excludeDomainsHint,
                    helperText: s.excludeDomainsHelper,
                    helperMaxLines: 2,
                  ),
                  validator: (val) {
                    if (val == null || val.trim().isEmpty) return null;
                    final items = val
                        .split(RegExp(r'[\r\n,]+'))
                        .map((e) => e.trim())
                        .where((e) => e.isNotEmpty);
                    for (final item in items) {
                      if (normalizeExcludeDomain(item) == null) {
                        return s.t(
                          'Invalid domain: $item',
                          '无效域名：$item',
                        );
                      }
                    }
                    return null;
                  },
                ),
                if (widget.supportsLocalProxy) ...<Widget>[
                  const SizedBox(height: 12),
                  TextFormField(
                    controller: _localProxyCtrl,
                    decoration: InputDecoration(
                      labelText: s.localProxyLabel,
                      hintText: s.localProxyHint,
                    ),
                    validator: (val) {
                      if (val == null || val.trim().isEmpty) return null;
                      if (!isValidLocalProxyAddr(val)) {
                        return s.t(
                          'Enter IP:PORT (port 1024-65535, e.g. 127.0.0.1:1080) or port number.',
                          '请输入 IP:端口（端口 1024-65535，如 127.0.0.1:1080）或端口号。',
                        );
                      }
                      if (!isLoopbackLocalProxyAddr(val) && !_allowLan) {
                        return s.t(
                          'Enable "Allow Local Network (LAN)" before binding a non-loopback proxy address.',
                          '绑定非回环代理地址前请先开启「允许局域网设备访问 (LAN)」。',
                        );
                      }
                      return null;
                    },
                  ),
                ],
                if (widget.supportsPerAppSplitTunnel) ...<Widget>[
                  const SizedBox(height: 12),
                  PortaSelectField<String>(
                    key: ValueKey<String>('app-mode-$_appMode'),
                    label: s.appSplitTitle,
                    value: _appMode,
                    cancelLabel: s.cancel,
                    useCupertino: widget.isIOS,
                    usePopupMenu: widget.asDialog,
                    options: <PortaSelectOption<String>>[
                      PortaSelectOption<String>(value: 'all', label: s.appModeAll),
                      PortaSelectOption<String>(
                        value: 'except',
                        label: s.appModeExcept,
                      ),
                      PortaSelectOption<String>(
                        value: 'only',
                        label: s.appModeOnly,
                      ),
                    ],
                    onChanged: (v) => setState(() => _appMode = v),
                  ),
                  if (_appMode != 'all') ...<Widget>[
                    const SizedBox(height: 8),
                    OutlinedButton.icon(
                      onPressed: _openAppPicker,
                      icon: const Icon(Icons.apps_rounded, size: 17),
                      label: Text(
                        _selectedApps.isEmpty
                            ? s.selectApps
                            : '${s.selectApps} (${s.appsSelectedCount(_selectedApps.length)})',
                      ),
                    ),
                  ],
                ],
                const SizedBox(height: 8),
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  title: Text(s.bypassChina, style: const TextStyle(fontSize: 14)),
                  value: _bypassChina,
                  activeTrackColor: palette.accent,
                  onChanged: (v) => setState(() => _bypassChina = v),
                ),
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  title: Text(s.allowLan, style: const TextStyle(fontSize: 14)),
                  value: _allowLan,
                  activeTrackColor: palette.accent,
                  onChanged: (v) => setState(() => _allowLan = v),
                ),
                if (widget.supportsStrictLeakGuard)
                  SwitchListTile.adaptive(
                    contentPadding: EdgeInsets.zero,
                    title: Text(
                      s.strictLeakGuardLabel,
                      style: const TextStyle(fontSize: 14),
                    ),
                    subtitle: Text(
                      s.strictLeakGuardHint,
                      style: TextStyle(fontSize: 11.5, color: palette.textMuted),
                    ),
                    value: _strictLeakGuard,
                    activeTrackColor: palette.accent,
                    onChanged: (v) => setState(() => _strictLeakGuard = v),
                  ),
                if (widget.supportsConnectAtLogin && !widget.supportsTrustedWifiSsids)
                  SwitchListTile.adaptive(
                    contentPadding: EdgeInsets.zero,
                    title: Text(
                      s.connectAtLogin,
                      style: const TextStyle(fontSize: 14),
                    ),
                    value: _connectAtLogin,
                    activeTrackColor: palette.accent,
                    onChanged: (v) => setState(() => _connectAtLogin = v),
                  ),
                if (widget.supportsTrustedWifiSsids) ...<Widget>[
                  const SizedBox(height: 8),
                  PortaSelectField<String>(
                    key: ValueKey<String>('ondemand-$_onDemandMode'),
                    label: s.onDemandModeLabel,
                    value: _onDemandMode,
                    cancelLabel: s.cancel,
                    useCupertino: widget.isIOS,
                    usePopupMenu: widget.asDialog,
                    options: <PortaSelectOption<String>>[
                      PortaSelectOption<String>(value: 'off', label: s.onDemandOff),
                      PortaSelectOption<String>(
                        value: 'always',
                        label: s.onDemandAlways,
                      ),
                      PortaSelectOption<String>(
                        value: 'untrusted_wifi',
                        label: s.onDemandUntrustedWifi,
                      ),
                      PortaSelectOption<String>(
                        value: 'wifi_only',
                        label: s.onDemandWifiOnly,
                      ),
                      if (widget.isIOS)
                        PortaSelectOption<String>(
                          value: 'cellular_only',
                          label: s.onDemandCellularOnly,
                        ),
                    ],
                    onChanged: (v) {
                      setState(() {
                        _onDemandMode = v;
                        _connectAtLogin = v != 'off';
                      });
                    },
                  ),
                ],
                if (widget.supportsTrustedWifiSsids && _onDemandMode != 'off') ...<Widget>[
                  const SizedBox(height: 8),
                  TextFormField(
                    controller: _trustedWifiSsidsCtrl,
                    maxLines: 3,
                    minLines: 2,
                    decoration: InputDecoration(
                      labelText: s.trustedWifiSsidsLabel,
                      hintText: s.trustedWifiSsidsHint,
                    ),
                  ),
                ],
              ],
              if (_saveError != null) ...<Widget>[
                const SizedBox(height: 12),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                  decoration: BoxDecoration(
                    color: palette.danger.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(
                      color: palette.danger.withValues(alpha: 0.35),
                    ),
                  ),
                  child: Row(
                    children: <Widget>[
                      Icon(Icons.error_outline_rounded, size: 18, color: palette.danger),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          _saveError!,
                          style: TextStyle(fontSize: 12.5, color: palette.danger),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              const SizedBox(height: 16),
              Row(
                children: <Widget>[
                  Expanded(
                    child: OutlinedButton(
                      onPressed: _saving ? null : () => Navigator.of(context).pop(false),
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size.fromHeight(46),
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(12),
                        ),
                      ),
                      child: Text(s.cancel),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    flex: 2,
                    child: FilledButton(
                      onPressed: _saving ? null : _submit,
                      style: FilledButton.styleFrom(
                        minimumSize: const Size.fromHeight(46),
                        backgroundColor: palette.accent,
                        foregroundColor: Colors.white,
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(12),
                        ),
                      ),
                      child: _saving
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: Colors.white,
                              ),
                            )
                          : Text(
                              s.saveProfile,
                              style: const TextStyle(fontWeight: FontWeight.w600),
                            ),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      );

    if (widget.asPage) {
      final titleText = _isEdit ? s.editProfile : s.addProfile;
      return Scaffold(
        appBar: widget.isIOS
            ? CupertinoNavigationBar(
                backgroundColor: palette.surface,
                border: Border(
                  bottom: BorderSide(color: palette.border, width: 0.5),
                ),
                middle: Text(
                  titleText,
                  style: TextStyle(color: palette.textPrimary),
                ),
                trailing: widget.supportsQrScan
                    ? CupertinoButton(
                        padding: EdgeInsets.zero,
                        minimumSize: Size.zero,
                        onPressed: _handleScanQr,
                        child: Icon(
                          CupertinoIcons.qrcode_viewfinder,
                          size: 22,
                          color: palette.accent,
                        ),
                      )
                    : null,
              )
            : AppBar(
                title: Text(titleText),
                actions: <Widget>[
                  if (widget.supportsQrScan)
                    TextButton.icon(
                      onPressed: _handleScanQr,
                      icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                      label: Text(s.scanQr),
                    ),
                ],
              ),
        body: SafeArea(child: formBody),
      );
    }

    return Container(
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: widget.asDialog
            ? BorderRadius.circular(24)
            : const BorderRadius.vertical(top: Radius.circular(24)),
        border: widget.asDialog
            ? Border.all(color: palette.borderStrong)
            : Border(top: BorderSide(color: palette.borderStrong)),
      ),
      padding: widget.asDialog
          ? const EdgeInsets.fromLTRB(24, 20, 24, 24)
          : EdgeInsets.fromLTRB(20, 14, 20, 20 + bottomInset),
      child: Material(
        type: MaterialType.transparency,
        child: formBody,
      ),
    );
  }
}

class _AppPickerDialog extends StatefulWidget {
  const _AppPickerDialog({
    required this.strings,
    required this.installedApps,
    required this.initialSelected,
    this.appMode = 'except',
    this.asPage = false,
    this.useCupertino = false,
  });

  final PortaStrings strings;
  final List<InstalledAppInfo> installedApps;
  final Set<String> initialSelected;
  final String appMode;
  final bool asPage;
  final bool useCupertino;

  @override
  State<_AppPickerDialog> createState() => _AppPickerDialogState();
}

class _AppPickerDialogState extends State<_AppPickerDialog> {
  late final Set<String> _selected;
  final TextEditingController _searchCtrl = TextEditingController();
  String _query = '';
  bool _showSystemApps = false;
  String? _presetNote;

  @override
  void initState() {
    super.initState();
    _selected = Set<String>.from(widget.initialSelected);
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  void _applyChinaAppsPreset() {
    var added = 0;
    for (final app in widget.installedApps) {
      if (kCommonChinaAppPackages.contains(app.packageName)) {
        if (_selected.add(app.packageName)) {
          added++;
        }
      }
    }
    setState(() {
      _presetNote = widget.strings.chinaAppsExcludedToast(added);
    });
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final s = widget.strings;
    final all = <InstalledAppInfo>[...widget.installedApps];
    final known = all.map((a) => a.packageName).toSet();
    for (final pkg in _selected) {
      if (!known.contains(pkg)) {
        all.add(InstalledAppInfo(packageName: pkg, label: pkg));
      }
    }
    final filteredByType = _showSystemApps
        ? all
        : all
            .where((a) => !a.isSystemApp || _selected.contains(a.packageName))
            .toList(growable: false);
    final q = _query.trim().toLowerCase();
    final visible = q.isEmpty
        ? filteredByType
        : filteredByType
            .where(
              (a) =>
                  a.label.toLowerCase().contains(q) ||
                  a.packageName.toLowerCase().contains(q),
            )
            .toList(growable: false);

    final pickerBody = Column(
      children: <Widget>[
        TextField(
          controller: _searchCtrl,
          decoration: InputDecoration(
            hintText: s.searchAppsHint,
            prefixIcon: const Icon(Icons.search_rounded, size: 18),
            isDense: true,
          ),
          onChanged: (v) => setState(() => _query = v),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: <Widget>[
            FilterChip(
              label: Text(
                s.showSystemApps,
                style: const TextStyle(fontSize: 12),
              ),
              selected: _showSystemApps,
              onSelected: (v) => setState(() => _showSystemApps = v),
              visualDensity: VisualDensity.compact,
            ),
            if (widget.appMode == 'except')
              ActionChip(
                avatar: Icon(Icons.public_rounded, size: 15, color: palette.accent),
                label: Text(
                  s.excludeChinaApps,
                  style: const TextStyle(fontSize: 12),
                ),
                onPressed: _applyChinaAppsPreset,
                visualDensity: VisualDensity.compact,
              ),
          ],
        ),
        if (_presetNote != null) ...<Widget>[
          const SizedBox(height: 6),
          Align(
            alignment: Alignment.centerLeft,
            child: Text(
              _presetNote!,
              style: TextStyle(fontSize: 11.5, color: palette.accent),
            ),
          ),
        ],
        const SizedBox(height: 8),
        Expanded(
          child: visible.isEmpty
              ? Center(
                  child: Text(
                    s.noAppsMatch,
                    style: TextStyle(fontSize: 13, color: palette.textMuted),
                  ),
                )
              : ListView.builder(
                  itemCount: visible.length,
                  itemExtent: 56,
                  itemBuilder: (context, index) {
                    final app = visible[index];
                    final checked = _selected.contains(app.packageName);
                    return CheckboxListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      value: checked,
                      activeColor: palette.accent,
                      title: Text(
                        app.label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 13.5),
                      ),
                      subtitle: Text(
                        app.packageName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: palette.textMuted,
                        ),
                      ),
                      onChanged: (val) {
                        setState(() {
                          if (val == true) {
                            _selected.add(app.packageName);
                          } else {
                            _selected.remove(app.packageName);
                          }
                        });
                      },
                    );
                  },
                ),
        ),
      ],
    );

    if (widget.asPage) {
      return Scaffold(
        appBar: widget.useCupertino
            ? CupertinoNavigationBar(
                backgroundColor: palette.surface,
                border: Border(
                  bottom: BorderSide(color: palette.border, width: 0.5),
                ),
                middle: Text(
                  s.selectApps,
                  style: TextStyle(color: palette.textPrimary),
                ),
                trailing: CupertinoButton(
                  padding: EdgeInsets.zero,
                  minimumSize: Size.zero,
                  onPressed: () => Navigator.of(context).pop(_selected),
                  child: Text(
                    '${s.done} (${_selected.length})',
                    style: TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w600,
                      color: palette.accent,
                    ),
                  ),
                ),
              )
            : AppBar(
                title: Text(s.selectApps),
                actions: <Widget>[
                  Padding(
                    padding: const EdgeInsets.only(right: 8),
                    child: FilledButton(
                      onPressed: () => Navigator.of(context).pop(_selected),
                      style: FilledButton.styleFrom(
                        backgroundColor: palette.accent,
                        foregroundColor: Colors.white,
                      ),
                      child: Text('${s.done} (${_selected.length})'),
                    ),
                  ),
                ],
              ),
        body: SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
            child: pickerBody,
          ),
        ),
      );
    }

    return AlertDialog(
      title: Text(s.selectApps),
      content: SizedBox(
        width: 420,
        height: 460,
        child: pickerBody,
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(s.cancel),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_selected),
          style: FilledButton.styleFrom(
            backgroundColor: palette.accent,
            foregroundColor: Colors.white,
          ),
          child: Text('${s.done} (${_selected.length})'),
        ),
      ],
    );
  }
}
