import 'dart:convert';

enum PortaTone {
  connected,
  working,
  warning,
  danger,
  offline;

  static PortaTone parse(String raw) {
    switch (raw.toLowerCase()) {
      case 'connected':
        return PortaTone.connected;
      case 'working':
        return PortaTone.working;
      case 'warning':
        return PortaTone.warning;
      case 'danger':
        return PortaTone.danger;
      default:
        return PortaTone.offline;
    }
  }
}

enum LogFilter { all, errors, routing }

String normalizeAppMode(String raw) {
  switch (raw.trim().toLowerCase()) {
    case 'only':
      return 'only';
    case 'except':
    case 'exclude':
      return 'except';
    default:
      return 'all';
  }
}

class InstalledAppInfo {
  const InstalledAppInfo({
    required this.packageName,
    required this.label,
    this.isSystemApp = false,
  });

  final String packageName;
  final String label;
  final bool isSystemApp;

  factory InstalledAppInfo.fromJson(Map<String, dynamic> json) {
    final pkg = _asString(json['packageName']);
    final lbl = _asString(json['label']);
    return InstalledAppInfo(
      packageName: pkg,
      label: lbl.isNotEmpty ? lbl : pkg,
      isSystemApp: _asBool(json['isSystemApp']),
    );
  }
}

/// Curated Mainland China domestic Android app package IDs used by the one-tap
/// Per-App split-tunnel exclusion preset (only installed packages are added).
const Set<String> kCommonChinaAppPackages = <String>{
  'com.tencent.mm',
  'com.eg.android.AlipayGphone',
  'com.autonavi.minimap',
  'com.baidu.BaiduMap',
  'com.taobao.taobao',
  'com.jingdong.app.mall',
  'com.sankuai.meituan',
  'com.ss.android.ugc.aweme',
  'tv.danmaku.bili',
  'com.xingin.xhs',
  'com.xunmeng.pinduoduo',
  'com.sina.weibo',
  'com.alibaba.android.rimet',
  'com.ss.android.lark',
  'com.unionpay',
  'com.icbc',
  'cmb.pb',
  'com.android.bankabc',
  'com.chinamworld.main',
  'com.chinamworld.bocmbci',
  'com.tencent.mobileqq',
  'com.netease.cloudmusic',
  'com.tencent.qqmusic',
  'com.ctrip.android.view',
  'com.sdu.didi.psnger',
};

String normalizeOnDemandMode(String raw) {
  switch (raw.trim().toLowerCase()) {
    case 'always':
    case 'untrusted_wifi':
    case 'wifi_only':
    case 'cellular_only':
    case 'off':
      return raw.trim().toLowerCase();
    default:
      return '';
  }
}

String? normalizeExcludeDomain(String raw) {
  var trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith('*.')) {
    trimmed = trimmed.substring(2);
  }
  trimmed = trimmed.replaceFirst(RegExp(r'^\.+'), '').replaceFirst(RegExp(r'\.+$'), '');
  if (trimmed.isEmpty || trimmed.length > 253) return null;
  if (trimmed.contains(':') || RegExp(r'^[0-9.]+$').hasMatch(trimmed)) {
    return null;
  }
  final labels = trimmed.split('.');
  if (labels.length < 2) return null;
  for (final label in labels) {
    if (label.isEmpty || label.length > 63) return null;
    if (label.startsWith('-') || label.endsWith('-')) return null;
    if (!RegExp(r'^[a-z0-9-]+$').hasMatch(label)) return null;
  }
  return trimmed;
}

bool isValidExcludeCidr(String raw) {
  final trimmed = raw.trim();
  final slash = trimmed.indexOf('/');
  if (slash <= 0 || slash != trimmed.lastIndexOf('/')) return false;
  final addr = trimmed.substring(0, slash);
  final prefix = int.tryParse(trimmed.substring(slash + 1));
  if (prefix == null || prefix <= 0) return false;
  if (addr.contains(':')) {
    if (prefix > 128) return false;
    final List<int> bytes;
    try {
      bytes = Uri.parseIPv6Address(addr);
    } on FormatException {
      return false;
    }
    if (bytes.length != 16) return false;
    final isZero = bytes.every((b) => b == 0);
    final isLoopback =
        bytes.sublist(0, 15).every((b) => b == 0) && bytes[15] == 1;
    final isMulticast = bytes[0] == 0xff;
    final isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
    if (isZero || isLoopback || isMulticast || isLinkLocal) return false;
    final isV4Mapped = bytes.sublist(0, 10).every((b) => b == 0) &&
        bytes[10] == 0xff &&
        bytes[11] == 0xff;
    if (isV4Mapped) {
      final b0 = bytes[12];
      final b1 = bytes[13];
      if (b0 == 0 || b0 == 127 || b0 >= 224 || (b0 == 169 && b1 == 254)) {
        return false;
      }
    }
    return true;
  }
  final parts = addr.split('.');
  if (parts.length != 4 || prefix > 32) return false;
  final octets = <int>[];
  for (final part in parts) {
    final v = int.tryParse(part);
    if (v == null || v < 0 || v > 255) return false;
    octets.add(v);
  }
  if (octets[0] == 0 ||
      octets[0] == 127 ||
      octets[0] >= 224 ||
      (octets[0] == 169 && octets[1] == 254)) {
    return false;
  }
  return true;
}

bool isValidLocalProxyAddr(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) return true;
  final barePort = int.tryParse(trimmed);
  if (barePort != null) {
    return barePort >= 1024 && barePort <= 65535;
  }
  final colon = trimmed.lastIndexOf(':');
  if (colon <= 0) return false;
  final host = trimmed.substring(0, colon);
  final port = int.tryParse(trimmed.substring(colon + 1));
  if (port == null || port < 1024 || port > 65535) return false;
  if (host.startsWith('[') && host.endsWith(']')) {
    final inner = host.substring(1, host.length - 1);
    return inner.isNotEmpty && RegExp(r'^[0-9a-fA-F:]+$').hasMatch(inner);
  }
  final parts = host.split('.');
  if (parts.length != 4) return false;
  return parts.every((p) {
    final v = int.tryParse(p);
    return v != null && v >= 0 && v <= 255;
  });
}

/// Returns `true` when [raw] is empty or resolves to a loopback bind address
/// (`127.0.0.0/8`, `[::1]`, or a bare port which binds `127.0.0.1:PORT`).
bool isLoopbackLocalProxyAddr(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty || int.tryParse(trimmed) != null) return true;
  final colon = trimmed.lastIndexOf(':');
  if (colon <= 0) return false;
  final host = trimmed.substring(0, colon);
  if (host.startsWith('[') && host.endsWith(']')) {
    final inner = host.substring(1, host.length - 1).toLowerCase();
    return inner == '::1' || inner == '0:0:0:0:0:0:0:1';
  }
  final parts = host.split('.');
  return parts.length == 4 && int.tryParse(parts[0]) == 127;
}

class PortaProfile {
  const PortaProfile({
    required this.id,
    required this.name,
    required this.serverUrl,
    this.backupServers = const <String>[],
    this.manifestSources = const <String>[],
    this.bypassChina = false,
    this.transport = 'auto',
    this.allowLan = false,
    this.connectAtLogin = false,
    this.relay = '',
    this.browser = 'auto',
    this.evasion = 'auto',
    this.tlsEch = 'auto',
    this.echConfig = '',
    this.excludeRoutes = const <String>[],
    this.excludeDomains = const <String>[],
    this.trustedWifiSsids = const <String>[],
    this.strictLeakGuard = true,
    this.onDemandMode = '',
    this.localProxy = '',
    this.appMode = 'all',
    this.apps = const <String>[],
    this.selected = false,
    this.active = false,
    this.status = '',
  });

  final String id;
  final String name;
  final String serverUrl;
  final List<String> backupServers;
  final List<String> manifestSources;
  final bool bypassChina;
  final String transport;
  final bool allowLan;
  final bool connectAtLogin;
  final String relay;
  final String browser;
  final String evasion;
  final String tlsEch;
  final String echConfig;
  final List<String> excludeRoutes;
  final List<String> excludeDomains;
  final List<String> trustedWifiSsids;
  final bool strictLeakGuard;
  final String onDemandMode;
  final String localProxy;
  final String appMode;
  final List<String> apps;
  final bool selected;
  final bool active;
  final String status;

  factory PortaProfile.fromJson(Map<String, dynamic> json) {
    final connectAtLogin = _asBool(json['connectAtLogin']);
    final rawMode = normalizeOnDemandMode(_asString(json['onDemandMode']));
    return PortaProfile(
      id: _asString(json['id']),
      name: _asString(json['name']),
      serverUrl: _asString(json['serverUrl']),
      backupServers: _asStringList(json['backupServers']),
      manifestSources: _asStringList(json['manifestSources']),
      bypassChina: _asBool(json['bypassChina']),
      transport: _asString(json['transport'], fallback: 'auto'),
      allowLan: _asBool(json['allowLan']),
      connectAtLogin: connectAtLogin,
      relay: _asString(json['relay']),
      browser: _asString(json['browser'], fallback: 'auto'),
      evasion: normalizeEvasion(_asString(json['evasion'], fallback: 'auto')),
      tlsEch: normalizeTlsEch(_asString(json['tlsEch'], fallback: 'auto')),
      echConfig: _asString(json['echConfig']),
      excludeRoutes: _asStringList(json['excludeRoutes']),
      excludeDomains: _asStringList(json['excludeDomains']),
      trustedWifiSsids: _asStringList(json['trustedWifiSsids']),
      strictLeakGuard: json.containsKey('strictLeakGuard')
          ? _asBool(json['strictLeakGuard'])
          : true,
      onDemandMode: rawMode.isNotEmpty
          ? rawMode
          : (connectAtLogin ? 'always' : 'off'),
      localProxy: _asString(json['localProxy']),
      appMode: normalizeAppMode(_asString(json['appMode'], fallback: 'all')),
      apps: _asStringList(json['apps']),
      selected: _asBool(json['selected']),
      active: _asBool(json['active']),
      status: _asString(json['status']),
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'id': id,
        'name': name,
        'serverUrl': serverUrl,
        'backupServers': backupServers,
        'manifestSources': manifestSources,
        'bypassChina': bypassChina,
        'transport': transport,
        'allowLan': allowLan,
        'connectAtLogin': connectAtLogin,
        'relay': relay,
        'browser': browser,
        'evasion': evasion,
        'tlsEch': tlsEch,
        'echConfig': echConfig,
        'excludeRoutes': excludeRoutes,
        'excludeDomains': excludeDomains,
        'trustedWifiSsids': trustedWifiSsids,
        'strictLeakGuard': strictLeakGuard,
        'onDemandMode': onDemandMode,
        'localProxy': localProxy,
        'appMode': appMode,
        'apps': apps,
        'selected': selected,
        'active': active,
        'status': status,
      };

  String get displayEndpoint {
    if (serverUrl.isNotEmpty) {
      return serverUrl.replaceFirst(RegExp(r'^https?://'), '');
    }
    if (manifestSources.isNotEmpty) {
      return 'Fleet (${manifestSources.length})';
    }
    return '';
  }

  bool get isFleetProfile => manifestSources.isNotEmpty;
}

class ProfileDraft {
  const ProfileDraft({
    this.id = '',
    required this.name,
    required this.serverUrl,
    this.backupServers = const <String>[],
    this.transport = 'auto',
    this.token = '',
    this.allowLan = false,
    this.connectAtLogin = false,
    this.bypassChina,
    this.relay = '',
    this.browser = 'auto',
    this.evasion = 'auto',
    this.tlsEch = 'auto',
    this.echConfig = '',
    this.excludeRoutes,
    this.excludeDomains,
    this.trustedWifiSsids,
    this.strictLeakGuard,
    this.onDemandMode,
    this.localProxy,
    this.appMode,
    this.apps,
  });

  final String id;
  final String name;
  final String serverUrl;
  final List<String> backupServers;
  final String transport;
  final String token;
  final bool allowLan;
  final bool connectAtLogin;
  final bool? bypassChina;
  final String relay;
  final String browser;
  final String evasion;
  final String tlsEch;
  final String echConfig;
  final List<String>? excludeRoutes;
  final List<String>? excludeDomains;
  final List<String>? trustedWifiSsids;
  final bool? strictLeakGuard;
  final String? onDemandMode;
  final String? localProxy;
  final String? appMode;
  final List<String>? apps;

  Map<String, dynamic> toJson() {
    final map = <String, dynamic>{
      'id': id,
      'name': name,
      'serverUrl': serverUrl,
      'backupServers': backupServers,
      'transport': transport,
      'token': token,
      'allowLan': allowLan,
      'connectAtLogin': connectAtLogin,
      'relay': relay,
      'browser': browser,
      'evasion': evasion,
      'tlsEch': tlsEch,
      'echConfig': echConfig,
    };
    if (bypassChina != null) {
      map['bypassChina'] = bypassChina;
    }
    if (excludeRoutes != null) {
      map['excludeRoutes'] = excludeRoutes;
    }
    if (excludeDomains != null) {
      map['excludeDomains'] = excludeDomains;
    }
    if (trustedWifiSsids != null) {
      map['trustedWifiSsids'] = trustedWifiSsids;
    }
    if (strictLeakGuard != null) {
      map['strictLeakGuard'] = strictLeakGuard;
    }
    if (onDemandMode != null) {
      map['onDemandMode'] = onDemandMode;
    }
    if (localProxy != null) {
      map['localProxy'] = localProxy;
    }
    if (appMode != null) {
      map['appMode'] = appMode;
    }
    if (apps != null) {
      map['apps'] = apps;
    }
    return map;
  }
}

class PortaEvasionTelemetry {
  const PortaEvasionTelemetry({
    this.tlsFragmentedHandshakes = 0,
    this.tlsAutoEscalations = 0,
    this.quicDecoyHandshakes = 0,
    this.quicAutoEscalations = 0,
    this.echHandshakes = 0,
    this.echFallbacks = 0,
    this.dohFragmentRetries = 0,
    this.activeTlsEscalations = 0,
    this.activeQuicEscalations = 0,
  });

  final int tlsFragmentedHandshakes;
  final int tlsAutoEscalations;
  final int quicDecoyHandshakes;
  final int quicAutoEscalations;
  final int echHandshakes;
  final int echFallbacks;
  final int dohFragmentRetries;
  final int activeTlsEscalations;
  final int activeQuicEscalations;

  factory PortaEvasionTelemetry.fromJson(Map<String, dynamic> json) {
    return PortaEvasionTelemetry(
      tlsFragmentedHandshakes: _asInt(json['tlsFragmentedHandshakes']),
      tlsAutoEscalations: _asInt(json['tlsAutoEscalations']),
      quicDecoyHandshakes: _asInt(json['quicDecoyHandshakes']),
      quicAutoEscalations: _asInt(json['quicAutoEscalations']),
      echHandshakes: _asInt(json['echHandshakes']),
      echFallbacks: _asInt(json['echFallbacks']),
      dohFragmentRetries: _asInt(json['dohFragmentRetries']),
      activeTlsEscalations: _asInt(json['activeTlsEscalations']),
      activeQuicEscalations: _asInt(json['activeQuicEscalations']),
    );
  }

  int get totalEvadedHandshakes => tlsFragmentedHandshakes + quicDecoyHandshakes;
  int get totalAutoEscalations => tlsAutoEscalations + quicAutoEscalations;
  bool get hasActivity =>
      totalEvadedHandshakes > 0 ||
      totalAutoEscalations > 0 ||
      echHandshakes > 0 ||
      echFallbacks > 0 ||
      dohFragmentRetries > 0;
}

class PortaTrafficSample {
  const PortaTrafficSample({
    required this.timestamp,
    required this.bytesUploaded,
    required this.bytesDownloaded,
    required this.uploadRate,
    required this.downloadRate,
  });

  final DateTime timestamp;
  final int bytesUploaded;
  final int bytesDownloaded;
  final int uploadRate;
  final int downloadRate;

  factory PortaTrafficSample.fromJson(Map<String, dynamic> json) {
    return PortaTrafficSample(
      timestamp: DateTime.now(),
      bytesUploaded: _asInt(json['bytesUploaded']),
      bytesDownloaded: _asInt(json['bytesDownloaded']),
      uploadRate: _asInt(json['uploadRate']),
      downloadRate: _asInt(json['downloadRate']),
    );
  }
}

class GatewayRegionInfo {
  const GatewayRegionInfo({
    required this.code,
    required this.enName,
    required this.zhName,
  });

  final String code;
  final String enName;
  final String zhName;

  String isZhLabel(bool isZh) => isZh ? zhName : enName;

  String label({required bool isZh}) => '$code · ${isZh ? zhName : enName}';
}

/// Infers a friendly region code & label from an explicit manifest region hint
/// or common gateway hostname tokens (e.g., `porta-sg.example.com` -> `SG`).
GatewayRegionInfo? inferGatewayRegion(String url, {String? regionHint}) {
  const catalog = <String, GatewayRegionInfo>{
    'sg': GatewayRegionInfo(code: 'SG', enName: 'Singapore', zhName: '新加坡'),
    'singapore': GatewayRegionInfo(code: 'SG', enName: 'Singapore', zhName: '新加坡'),
    'jp': GatewayRegionInfo(code: 'JP', enName: 'Japan', zhName: '日本'),
    'tokyo': GatewayRegionInfo(code: 'JP', enName: 'Japan', zhName: '日本'),
    'osaka': GatewayRegionInfo(code: 'JP', enName: 'Japan', zhName: '日本'),
    'hk': GatewayRegionInfo(code: 'HK', enName: 'Hong Kong', zhName: '香港'),
    'hongkong': GatewayRegionInfo(code: 'HK', enName: 'Hong Kong', zhName: '香港'),
    'tw': GatewayRegionInfo(code: 'TW', enName: 'Taiwan', zhName: '台湾'),
    'taipei': GatewayRegionInfo(code: 'TW', enName: 'Taiwan', zhName: '台湾'),
    'kr': GatewayRegionInfo(code: 'KR', enName: 'Korea', zhName: '韩国'),
    'seoul': GatewayRegionInfo(code: 'KR', enName: 'Korea', zhName: '韩国'),
    'us': GatewayRegionInfo(code: 'US', enName: 'United States', zhName: '美国'),
    'uk': GatewayRegionInfo(code: 'UK', enName: 'United Kingdom', zhName: '英国'),
    'gb': GatewayRegionInfo(code: 'UK', enName: 'United Kingdom', zhName: '英国'),
    'london': GatewayRegionInfo(code: 'UK', enName: 'United Kingdom', zhName: '英国'),
    'de': GatewayRegionInfo(code: 'DE', enName: 'Germany', zhName: '德国'),
    'frankfurt': GatewayRegionInfo(code: 'DE', enName: 'Germany', zhName: '德国'),
    'nl': GatewayRegionInfo(code: 'NL', enName: 'Netherlands', zhName: '荷兰'),
    'fr': GatewayRegionInfo(code: 'FR', enName: 'France', zhName: '法国'),
    'ca': GatewayRegionInfo(code: 'CA', enName: 'Canada', zhName: '加拿大'),
    'au': GatewayRegionInfo(code: 'AU', enName: 'Australia', zhName: '澳大利亚'),
    'in': GatewayRegionInfo(code: 'IN', enName: 'India', zhName: '印度'),
  };
  final hint = regionHint?.trim().toLowerCase() ?? '';
  if (hint.isNotEmpty) {
    final direct = catalog[hint];
    if (direct != null) return direct;
    final prefix = hint.split(RegExp(r'[-_\s]')).first;
    if (catalog[prefix] != null) return catalog[prefix];
  }
  final host = (Uri.tryParse(url.trim())?.host ?? url.trim()).toLowerCase();
  if (host.isEmpty) return null;
  final firstLabel = host.split('.').first;
  for (final token in firstLabel.split(RegExp(r'[-_]+'))) {
    final cleaned = token.replaceFirst(RegExp(r'\d+$'), '');
    if (catalog[cleaned] != null) return catalog[cleaned];
  }
  return null;
}

class GatewayProbeResult {
  const GatewayProbeResult({
    required this.url,
    required this.host,
    this.latencyMs,
    required this.reachable,
    this.error,
  });

  final String url;
  final String host;
  final int? latencyMs;
  final bool reachable;
  final String? error;
}

class PortaSnapshot {
  const PortaSnapshot({
    this.platform = 'unknown',
    this.version = '0.1.93',
    this.profiles = const <PortaProfile>[],
    this.selectedProfileId = '',
    this.activeProfileId = '',
    this.status = 'Disconnected',
    this.detail = '',
    this.tone = PortaTone.offline,
    this.running = false,
    this.connected = false,
    this.restoring = false,
    this.disconnecting = false,
    this.recoveryAvailable = false,
    this.startupBlocked = false,
    this.address = '',
    this.transport = '',
    this.mtu = 0,
    this.connectedAt = '',
    this.connectedServer = '',
    this.bytesUploaded = 0,
    this.bytesDownloaded = 0,
    this.uploadRate = 0,
    this.downloadRate = 0,
    this.accountExpiresAt = 0,
    this.quotaBytes = 0,
    this.quotaUsedBytes,
    this.rateLimitKbps = 0,
    this.accountDenial = '',
    this.splitRoutes = const <String>[],
    this.splitDnsDomains = const <String>[],
    this.directPeers = const <String>[],
    this.signInUntil = '',
    this.signInSuggested = false,
    this.evasionTelemetry,
    this.activity = const <String>[],
  });

  final String platform;
  final String version;
  final List<PortaProfile> profiles;
  final String selectedProfileId;
  final String activeProfileId;
  final String status;
  final String detail;
  final PortaTone tone;
  final bool running;
  final bool connected;
  final bool restoring;
  final bool disconnecting;
  final bool recoveryAvailable;
  final bool startupBlocked;
  final String address;
  final String transport;
  final int mtu;
  final String connectedAt;
  final String connectedServer;
  final int bytesUploaded;
  final int bytesDownloaded;
  final int uploadRate;
  final int downloadRate;
  final int accountExpiresAt;
  final int quotaBytes;
  final int? quotaUsedBytes;
  final int rateLimitKbps;
  final String accountDenial;
  final List<String> splitRoutes;
  final List<String> splitDnsDomains;
  final List<String> directPeers;
  final String signInUntil;
  final bool signInSuggested;
  final PortaEvasionTelemetry? evasionTelemetry;
  final List<String> activity;

  factory PortaSnapshot.fromJson(Map<String, dynamic> json) {
    final rawProfiles = json['profiles'];
    final profiles = <PortaProfile>[];
    if (rawProfiles is List) {
      for (final item in rawProfiles) {
        if (item is Map) {
          profiles.add(PortaProfile.fromJson(Map<String, dynamic>.from(item)));
        }
      }
    }
    final rawTelemetry = json['evasionTelemetry'];
    final evasionTelemetry = rawTelemetry is Map
        ? PortaEvasionTelemetry.fromJson(Map<String, dynamic>.from(rawTelemetry))
        : null;
    return PortaSnapshot(
      platform: _asString(json['platform'], fallback: 'unknown'),
      version: _asString(json['version'], fallback: '0.1.93'),
      profiles: profiles,
      selectedProfileId: _asString(json['selectedProfileId']),
      activeProfileId: _asString(json['activeProfileId']),
      status: _asString(json['status'], fallback: 'Disconnected'),
      detail: _asString(json['detail']),
      tone: PortaTone.parse(_asString(json['tone'], fallback: 'offline')),
      running: _asBool(json['running']),
      connected: _asBool(json['connected']),
      restoring: _asBool(json['restoring']),
      disconnecting: _asBool(json['disconnecting']),
      recoveryAvailable: _asBool(json['recoveryAvailable']),
      startupBlocked: _asBool(json['startupBlocked']),
      address: _asString(json['address']),
      transport: _asString(json['transport']),
      mtu: _asInt(json['mtu']),
      connectedAt: _asString(json['connectedAt']),
      connectedServer: _asString(json['connectedServer']),
      bytesUploaded: _asInt(json['bytesUploaded']),
      bytesDownloaded: _asInt(json['bytesDownloaded']),
      uploadRate: _asInt(json['uploadRate']),
      downloadRate: _asInt(json['downloadRate']),
      accountExpiresAt: _asInt(json['accountExpiresAt']),
      quotaBytes: _asInt(json['quotaBytes']),
      quotaUsedBytes: json['quotaUsedBytes'] == null
          ? null
          : _asInt(json['quotaUsedBytes']),
      rateLimitKbps: _asInt(json['rateLimitKbps']),
      accountDenial: _asString(json['accountDenial']),
      splitRoutes: _asStringList(json['splitRoutes']),
      splitDnsDomains: _asStringList(json['splitDnsDomains']),
      directPeers: _asStringList(json['directPeers']),
      signInUntil: _asString(json['signInUntil']),
      signInSuggested: _asBool(json['signInSuggested']),
      evasionTelemetry: evasionTelemetry,
      activity: _asStringList(json['activity']),
    );
  }

  PortaSnapshot copyWithTraffic(PortaTrafficSample sample) {
    return PortaSnapshot(
      platform: platform,
      version: version,
      profiles: profiles,
      selectedProfileId: selectedProfileId,
      activeProfileId: activeProfileId,
      status: status,
      detail: detail,
      tone: tone,
      running: running,
      connected: connected,
      restoring: restoring,
      disconnecting: disconnecting,
      recoveryAvailable: recoveryAvailable,
      startupBlocked: startupBlocked,
      address: address,
      transport: transport,
      mtu: mtu,
      connectedAt: connectedAt,
      connectedServer: connectedServer,
      bytesUploaded: sample.bytesUploaded,
      bytesDownloaded: sample.bytesDownloaded,
      uploadRate: sample.uploadRate,
      downloadRate: sample.downloadRate,
      accountExpiresAt: accountExpiresAt,
      quotaBytes: quotaBytes,
      quotaUsedBytes: quotaUsedBytes,
      rateLimitKbps: rateLimitKbps,
      accountDenial: accountDenial,
      splitRoutes: splitRoutes,
      splitDnsDomains: splitDnsDomains,
      directPeers: directPeers,
      signInUntil: signInUntil,
      signInSuggested: signInSuggested,
      evasionTelemetry: evasionTelemetry,
      activity: activity,
    );
  }

  PortaProfile? get selectedProfile {
    if (profiles.isEmpty) return null;
    for (final p in profiles) {
      if (p.id == selectedProfileId || p.selected) return p;
    }
    return profiles.first;
  }

  PortaProfile? get activeProfile {
    if (activeProfileId.isEmpty) return null;
    for (final p in profiles) {
      if (p.id == activeProfileId || p.active) return p;
    }
    return null;
  }

  bool get isSigningIn {
    if (signInUntil.isEmpty) return false;
    final until = DateTime.tryParse(signInUntil);
    if (until == null) return false;
    return until.isAfter(DateTime.now().toUtc());
  }

  Duration? get signInRemaining {
    if (signInUntil.isEmpty) return null;
    final until = DateTime.tryParse(signInUntil);
    if (until == null) return null;
    final diff = until.difference(DateTime.now().toUtc());
    return diff.isNegative ? Duration.zero : diff;
  }
}

/// Normalizes a transport value to one of the canonical UI codes (`auto`, `prefer-h2`, `h3`, `h2`, `ws`).
String normalizeTransport(String raw) {
  switch (raw.trim().toLowerCase()) {
    case 'h3':
    case 'http3':
    case 'http/3':
    case 'quic':
      return 'h3';
    case 'prefer-h2':
    case 'prefer_h2':
      return 'prefer-h2';
    case 'h2':
    case 'http2':
    case 'http/2':
      return 'h2';
    case 'ws':
    case 'websocket':
    case 'websockets':
      return 'ws';
    default:
      return 'auto';
  }
}

/// Normalizes a browser fingerprint value to one of `auto`, `chrome`, `edge`, or `firefox`.
String normalizeBrowser(String raw) {
  switch (raw.trim().toLowerCase()) {
    case 'chrome':
      return 'chrome';
    case 'edge':
      return 'edge';
    case 'firefox':
      return 'firefox';
    default:
      return 'auto';
  }
}

/// Normalizes a DPI evasion mode to `off`, `auto`, `aggressive`, or `custom`.
String normalizeEvasion(String raw) {
  final trimmed = raw.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    return 'custom';
  }
  switch (trimmed.toLowerCase()) {
    case 'off':
    case 'none':
    case 'disabled':
      return 'off';
    case 'aggressive':
    case 'high':
      return 'aggressive';
    case 'custom':
      return 'custom';
    default:
      return 'auto';
  }
}

/// Normalizes a TLS ECH mode to `off`, `auto`, or `require`.
String normalizeTlsEch(String raw) {
  switch (raw.trim().toLowerCase()) {
    case 'off':
    case 'disabled':
      return 'off';
    case 'require':
    case 'required':
    case 'strict':
      return 'require';
    default:
      return 'auto';
  }
}

/// Lightweight parser for `porta://profile?...` URIs used to preview or prefill
/// the Flutter quick-setup form before handing the URI to the native backend.
class ParsedProfileUri {
  const ParsedProfileUri({
    this.name = '',
    this.serverUrl = '',
    this.backupServers = const <String>[],
    this.manifestSources = const <String>[],
    this.token = '',
    this.transport = 'auto',
    this.relay = '',
    this.allowLan = false,
    this.bypassChina = false,
    this.excludeRoutes = const <String>[],
    this.excludeDomains = const <String>[],
    this.evasion = '',
    this.tlsEch = '',
    this.echConfig = '',
  });

  final String name;
  final String serverUrl;
  final List<String> backupServers;
  final List<String> manifestSources;
  final String token;
  final String transport;
  final String relay;
  final bool allowLan;
  final bool bypassChina;
  final List<String> excludeRoutes;
  final List<String> excludeDomains;
  final String evasion;
  final String tlsEch;
  final String echConfig;

  static ParsedProfileUri? tryParse(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.toLowerCase().startsWith('porta://')) return null;
    final uri = Uri.tryParse(trimmed);
    if (uri == null || uri.host.toLowerCase() != 'profile') return null;

    final Map<String, List<String>> params;
    try {
      params = uri.queryParametersAll;
    } on FormatException {
      return null;
    }
    String firstOf(List<String> keys) {
      for (final key in keys) {
        final values = params[key];
        if (values != null) {
          for (final v in values) {
            if (v.trim().isNotEmpty) return v.trim();
          }
        }
      }
      return '';
    }

    List<String> allOf(List<String> keys) {
      final out = <String>[];
      for (final key in keys) {
        final values = params[key];
        if (values != null) {
          for (final v in values) {
            final t = v.trim();
            if (t.isNotEmpty) out.add(t);
          }
        }
      }
      return out;
    }

    final version = firstOf(<String>['v']);
    if (version.isNotEmpty && version != '1') {
      return null;
    }
    final server = firstOf(<String>['server', 'url']);
    if (server.isNotEmpty) {
      final serverUri = Uri.tryParse(server);
      if (serverUri == null ||
          serverUri.scheme.toLowerCase() != 'https' ||
          serverUri.host.isEmpty ||
          serverUri.userInfo.isNotEmpty ||
          (serverUri.path.isNotEmpty && serverUri.path != '/') ||
          serverUri.hasQuery ||
          serverUri.hasFragment) {
        return null;
      }
    }
    final backups = allOf(<String>['backup', 'backups']);
    for (final bk in backups) {
      final bkUri = Uri.tryParse(bk);
      if (bkUri == null ||
          bkUri.scheme.toLowerCase() != 'https' ||
          bkUri.host.isEmpty ||
          bkUri.userInfo.isNotEmpty ||
          (bkUri.path.isNotEmpty && bkUri.path != '/') ||
          bkUri.hasQuery ||
          bkUri.hasFragment) {
        return null;
      }
    }
    final thumbprintRaw = firstOf(<String>['thumbprint', 'sha256']);
    if (thumbprintRaw.isNotEmpty) {
      final stripped = thumbprintRaw.toLowerCase().startsWith('sha256:')
          ? thumbprintRaw.substring(7)
          : thumbprintRaw;
      final cleanHex = stripped.replaceAll(':', '').toLowerCase();
      if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(cleanHex)) {
        return null;
      }
    }
    final wsPathRaw = firstOf(<String>['ws_path', 'wsPath']);
    if (wsPathRaw.isNotEmpty &&
        (!wsPathRaw.startsWith('/') ||
            wsPathRaw == '/' ||
            wsPathRaw.contains('..') ||
            wsPathRaw.contains('?') ||
            wsPathRaw.contains('#'))) {
      return null;
    }
    final manifests = allOf(<String>['manifest', 'manifests']);
    final token = firstOf(<String>['token', 't']);
    final transport = firstOf(<String>['transport']);
    final relayValues = allOf(<String>['relay']);
    final relay = relayValues.firstWhere(
      (v) => !v.contains('='),
      orElse: () => '',
    );
    final allowLanRaw = firstOf(<String>['allow_lan', 'allowLan']).toLowerCase();
    final allowLan =
        allowLanRaw == '1' || allowLanRaw == 'true' || allowLanRaw == 'yes';
    final bypassRaw = firstOf(<String>['bypass_china', 'bypassChina']).toLowerCase();
    final bypassChina = bypassRaw == '1' || bypassRaw == 'true' || bypassRaw == 'yes';
    final evasionRaw = firstOf(<String>['evasion']);
    final hasFineGrainedEvasion = firstOf(<String>['tls_fragment']).isNotEmpty ||
        firstOf(<String>['tls_sni_mode']).isNotEmpty ||
        firstOf(<String>['tls_padding']).isNotEmpty ||
        firstOf(<String>['quic_evasion']).isNotEmpty;
    final tlsEchRaw = firstOf(<String>['tls_ech', 'ech', 'tlsEch']);
    final echConfig = firstOf(<String>['ech_config', 'echConfig']);
    final normalizedEvasion = hasFineGrainedEvasion
        ? 'custom'
        : (evasionRaw.isEmpty ? '' : normalizeEvasion(evasionRaw));
    final normalizedTlsEch = tlsEchRaw.isNotEmpty
        ? normalizeTlsEch(tlsEchRaw)
        : (normalizedEvasion == 'off'
            ? 'off'
            : (echConfig.isNotEmpty ? 'auto' : ''));
    var name = firstOf(<String>['name']);
    if (name.isEmpty && server.isNotEmpty) {
      final serverUri = Uri.tryParse(server);
      name = serverUri?.host ?? server;
    }
    if (name.isEmpty && manifests.isNotEmpty) {
      name = 'Porta Fleet';
    }
    final excludeRoutes = allOf(<String>['exclude'])
        .where(isValidExcludeCidr)
        .toList(growable: false);
    final excludeDomains = <String>[];
    for (final rawDom in allOf(<String>['exclude_domain', 'exclude_domains'])) {
      for (final part in rawDom.split(',')) {
        final norm = normalizeExcludeDomain(part);
        if (norm != null && !excludeDomains.contains(norm)) {
          excludeDomains.add(norm);
        }
      }
    }
    return ParsedProfileUri(
      name: name,
      serverUrl: server,
      backupServers: backups,
      manifestSources: manifests,
      token: token,
      transport: normalizeTransport(transport),
      relay: relay,
      allowLan: allowLan,
      bypassChina: bypassChina,
      excludeRoutes: excludeRoutes,
      excludeDomains: excludeDomains,
      evasion: normalizedEvasion,
      tlsEch: normalizedTlsEch,
      echConfig: echConfig,
    );
  }

  /// Synchronizes user-edited form fields into a `porta://profile?...` URI while
  /// preserving non-form fields (`manifest_key`, `manifest_secret`, `doh`, `sni`,
  /// `thumbprint`, `ws_path`, `exclude_route`, and `origin=IP:PORT` relay maps).
  static String syncFormOverrides(
    String rawServerUrl, {
    required String name,
    required List<String> backupServers,
    required String transport,
    required String token,
    required bool allowLan,
    required bool bypassChina,
    required String relay,
    required String browser,
    required String evasion,
    required String tlsEch,
    required String echConfig,
    List<String>? excludeRoutes,
    List<String>? excludeDomains,
  }) {
    final trimmed = rawServerUrl.trim();
    if (!trimmed.toLowerCase().startsWith('porta://')) return trimmed;
    final uri = Uri.tryParse(trimmed);
    if (uri == null || uri.host.toLowerCase() != 'profile') return trimmed;

    final Map<String, List<String>> existing;
    try {
      existing = uri.queryParametersAll;
    } on FormatException {
      return trimmed;
    }

    final replacedKeys = <String>{
      'name',
      'token',
      't',
      'backup',
      'backups',
      'transport',
      'allow_lan',
      'allowLan',
      'bypass_china',
      'bypassChina',
      'browser',
      'evasion',
      'tls_ech',
      'ech',
      'tlsEch',
      'ech_config',
      'echConfig',
      if (excludeRoutes != null) 'exclude',
      if (excludeDomains != null) ...<String>['exclude_domain', 'exclude_domains'],
    };

    final out = <String, List<String>>{};
    String originalEvasionJson = '';
    for (final entry in existing.entries) {
      if (entry.key == 'evasion') {
        for (final v in entry.value) {
          final t = v.trim();
          if (t.startsWith('{') && t.endsWith('}')) {
            originalEvasionJson = t;
          }
        }
      }
      if (entry.key == 'relay') {
        final mappedRelays =
            entry.value.where((v) => v.contains('=')).toList(growable: false);
        if (mappedRelays.isNotEmpty) {
          out['relay'] = <String>[...mappedRelays];
        }
        continue;
      }
      if (!replacedKeys.contains(entry.key)) {
        out[entry.key] = List<String>.from(entry.value);
      }
    }

    if (name.trim().isNotEmpty) {
      out['name'] = <String>[name.trim()];
    } else if (existing.containsKey('name')) {
      out['name'] = List<String>.from(existing['name']!);
    }
    if (token.trim().isNotEmpty) {
      out['token'] = <String>[token.trim()];
    } else if (existing.containsKey('token')) {
      out['token'] = List<String>.from(existing['token']!);
    } else if (existing.containsKey('t')) {
      out['t'] = List<String>.from(existing['t']!);
    }
    if (backupServers.isNotEmpty) {
      out['backup'] = backupServers;
    }
    if (relay.trim().isNotEmpty) {
      out['relay'] = <String>[...(out['relay'] ?? const <String>[]), relay.trim()];
    }
    final normTransport = normalizeTransport(transport);
    if (normTransport != 'auto' || existing.containsKey('transport')) {
      out['transport'] = <String>[normTransport];
    }
    if (allowLan || existing.containsKey('allow_lan') || existing.containsKey('allowLan')) {
      out['allow_lan'] = <String>[allowLan ? '1' : '0'];
    }
    if (bypassChina || existing.containsKey('bypass_china') || existing.containsKey('bypassChina')) {
      out['bypass_china'] = <String>[bypassChina ? '1' : '0'];
    }
    final normBrowser = normalizeBrowser(browser);
    if (normBrowser != 'auto' || existing.containsKey('browser')) {
      out['browser'] = <String>[normBrowser];
    }
    final normEch = normalizeTlsEch(tlsEch);
    final normEvasion = normalizeEvasion(evasion);
    final hasFineGrainedExisting = existing.containsKey('tls_fragment') ||
        existing.containsKey('tls_sni_mode') ||
        existing.containsKey('tls_padding') ||
        existing.containsKey('quic_evasion');
    if (normEvasion == 'custom' && originalEvasionJson.isNotEmpty) {
      var updatedJson = originalEvasionJson;
      try {
        final decoded = jsonDecode(originalEvasionJson);
        if (decoded is Map<String, dynamic>) {
          decoded['tls_ech'] = normEch;
          updatedJson = jsonEncode(decoded);
        }
      } on FormatException {
        // Keep original custom JSON string if malformed.
      }
      out['evasion'] = <String>[updatedJson];
    } else if (normEvasion == 'custom' && hasFineGrainedExisting) {
      // Preserve fine-grained query parameters from the imported link untouched.
      if (existing.containsKey('evasion')) {
        out['evasion'] = List<String>.from(existing['evasion']!);
      }
    } else {
      out.remove('tls_fragment');
      out.remove('tls_sni_mode');
      out.remove('tls_padding');
      out.remove('quic_evasion');
      if (normEvasion != 'auto' || existing.containsKey('evasion')) {
        out['evasion'] = <String>[normEvasion];
      }
    }
    if (normEch != 'auto' ||
        existing.containsKey('tls_ech') ||
        existing.containsKey('ech') ||
        existing.containsKey('tlsEch')) {
      out['tls_ech'] = <String>[normEch];
    }
    if (echConfig.trim().isNotEmpty) {
      out['ech_config'] = <String>[echConfig.trim()];
    }
    if (excludeRoutes != null && excludeRoutes.isNotEmpty) {
      out['exclude'] = List<String>.from(excludeRoutes);
    }
    if (excludeDomains != null && excludeDomains.isNotEmpty) {
      out['exclude_domain'] = List<String>.from(excludeDomains);
    }

    final parts = <String>[];
    for (final entry in out.entries) {
      final encKey = Uri.encodeQueryComponent(entry.key);
      for (final val in entry.value) {
        parts.add('$encKey=${Uri.encodeQueryComponent(val)}');
      }
    }
    return parts.isEmpty ? 'porta://profile' : 'porta://profile?${parts.join('&')}';
  }
}

String formatBytes(int bytes) {
  if (bytes <= 0) return '0 B';
  const units = <String>['B', 'KB', 'MB', 'GB', 'TB'];
  var value = bytes.toDouble();
  var index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  final decimals = value >= 100 || index == 0 ? 0 : 1;
  return '${value.toStringAsFixed(decimals)} ${units[index]}';
}

String formatRate(int bytesPerSec) {
  if (bytesPerSec <= 0) return '0 B/s';
  return '${formatBytes(bytesPerSec)}/s';
}

String formatDuration(Duration d) {
  final totalSeconds = d.inSeconds.clamp(0, 86400 * 999);
  final hours = totalSeconds ~/ 3600;
  final minutes = (totalSeconds % 3600) ~/ 60;
  final seconds = totalSeconds % 60;
  String two(int n) => n.toString().padLeft(2, '0');
  if (hours > 0) return '${two(hours)}:${two(minutes)}:${two(seconds)}';
  return '${two(minutes)}:${two(seconds)}';
}

String prettyJson(Object? value) =>
    const JsonEncoder.withIndent('  ').convert(value);

String _asString(Object? v, {String fallback = ''}) =>
    v is String ? v : fallback;

bool _asBool(Object? v) => v is bool ? v : false;

int _asInt(Object? v) {
  if (v is int) return v;
  if (v is num) return v.toInt();
  if (v is String) return int.tryParse(v) ?? 0;
  return 0;
}

List<String> _asStringList(Object? v) {
  if (v is List) {
    return v.whereType<String>().toList(growable: false);
  }
  return const <String>[];
}
