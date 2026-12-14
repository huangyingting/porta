enum PortaLocale { en, zh }

class PortaStrings {
  const PortaStrings(this.locale);

  final PortaLocale locale;

  bool get isZh => locale == PortaLocale.zh;

  String t(String en, String zh) => isZh ? zh : en;

  String get appTitle => 'Porta';
  String get subtitle => t('Private Tunnel', '安全隧道');

  String get navHome => t('Overview', '概览');
  String get navProfiles => t('Profiles', '配置');
  String get navLogs => t('Activity', '日志');

  String get connect => t('Connect', '连接');
  String get disconnect => t('Disconnect', '断开');
  String get connecting => t('Connecting…', '正在连接…');
  String get disconnecting => t('Disconnecting…', '正在断开…');
  String get connected => t('Connected', '已连接');
  String get disconnected => t('Disconnected', '未连接');
  String get restoreNetwork => t('Restore Network', '恢复网络');
  String get signInNetwork => t('Sign in to Wi-Fi', '网络认证放行');
  String get pauseForSignIn => t('Pause for Wi-Fi sign-in', '暂停以登录校园/公共 Wi-Fi');

  String get liveTraffic => t('Live Traffic', '实时流量');
  String get download => t('Download', '下载');
  String get upload => t('Upload', '上传');
  String get peak => t('Peak', '峰值');
  String get sessionTime => t('Session', '时长');

  String get profilesTitle => t('Profiles', '服务器配置');
  String get addProfile => t('Add Profile', '新建配置');
  String get editProfile => t('Edit Profile', '编辑配置');
  String get deleteProfile => t('Delete', '删除');
  String get saveProfile => t('Save Profile', '保存配置');
  String get cancel => t('Cancel', '取消');
  String get quickSetup => t('Quick Import (porta://profile)', '快速导入 (porta://profile)');
  String get quickSetupHint => t(
        'Paste porta://profile?... link to auto-fill gateway, token & fleet',
        '粘贴 porta://profile?... 链接自动填充网关、令牌和集群配置',
      );
  String get applyLink => t('Apply Link', '解析链接');
  String get scanQr => t('Scan QR', '扫描二维码');
  String get noProfilesTitle => t('No profiles yet', '尚无服务器配置');
  String get noProfilesBody => t(
        'Paste a porta://profile link from your portal or add a gateway manually.',
        '从门户粘贴 porta://profile 链接，或手动添加一个网关配置。',
      );

  String get profileName => t('Profile Name', '配置名称');
  String get serverUrl => t('Gateway URL or porta://profile', '网关地址或 porta://profile');
  String get token => t('Access Token', '访问令牌');
  String get tokenPlaceholderEdit =>
      t('Leave empty to keep saved token', '留空则保留已保存的令牌');
  String get transport => t('Transport', '传输协议');
  String get transportAuto => t('Auto (QUIC -> H2 -> WS)', '自动 (QUIC -> H2 -> WS)');
  String get transportPreferH2 =>
      t('Prefer HTTP/2 (H2 -> WS)', '优先 HTTP/2 (H2 -> WS)');
  String get transportH3 => t('HTTP/3 (QUIC)', 'HTTP/3 (QUIC)');
  String get transportH2 => t('HTTP/2 (TLS)', 'HTTP/2 (TLS)');
  String get transportWs => t('WebSocket (CDN Rescue)', 'WebSocket (CDN 救援)');
  String get advancedSection => t('Advanced & Routing', '高级设置与路由');
  String get backupServers => t('Backup Gateways (one per line)', '备用网关（每行一个）');
  String get relay => t('Entry Relay (IP:PORT, optional)', '中转入口（IP:PORT，可选）');
  String get browserProfile => t('TLS Fingerprint', 'TLS 浏览器指纹');
  String get evasionMode => t('DPI Evasion', 'DPI 抗干扰策略');
  String get evasionAuto => t('Auto (Adaptive)', '自动（自适应升级）');
  String get evasionAggressive => t('Aggressive (Always Evade)', '强力（始终启用规避）');
  String get evasionOff => t('Off', '关闭');
  String get evasionCustom => t('Custom', '自定义');
  String get tlsEchMode => t('TLS ECH (Encrypted SNI)', 'TLS ECH（加密 SNI）');
  String get tlsEchAuto => t('Auto (Opportunistic)', '自动（协商启用）');
  String get tlsEchRequire => t('Require (Fail Closed)', '强制（必须使用 ECH）');
  String get tlsEchOff => t('Off', '关闭');
  String get echConfigLabel => t('ECH Config (Base64, optional)', 'ECH 配置（Base64，可选）');
  String get echConfigHint => t(
        'Leave empty to auto-discover via DNS HTTPS record',
        '留空则通过 DoH HTTPS 记录自动发现',
      );
  String get allowLan => t('Allow Local Network (LAN)', '允许局域网设备访问 (LAN)');
  String get bypassChina => t('China Direct Split-Tunnel', '中国大陆直连分流');
  String get connectAtLogin => t('Connect Automatically on Startup', '开机/启动时自动连接');

  String get fleetAuto => t('Fleet Auto', '集群自动调度');
  String get chinaDirect => t('China Direct', '大陆直连');
  String get dpiAggressiveBadge => t('DPI Aggressive', '强力抗干扰');
  String get dpiCustomBadge => t('DPI Custom', '自定义抗干扰');
  String get echBadge => t('ECH', 'ECH');
  String get echRequiredBadge => t('ECH Required', '强制 ECH');
  String dpiEvadedBadge(int count) => t('DPI ×$count', '抗干扰 ×$count');
  String dpiEscalatedBadge(int count) => t('Escalated ×$count', '自适应升级 ×$count');
  String echActiveBadge(int count) => t('ECH ×$count', 'ECH ×$count');
  String get fullTunnel => t('Full Tunnel', '全局隧道');
  String get splitTunnel => t('Split Tunnel', '分流隧道');
  String get directPeers => t('Direct P2P', '直连节点');

  String get accountLabel => t('Account', '账户状态');
  String get quotaLabel => t('Quota', '流量配额');
  String get speedLimitLabel => t('Cap', '限速');
  String get expiresLabel => t('Expires', '到期');

  String get activityTitle => t('Connection Log', '连接日志');
  String get filterAll => t('All', '全部');
  String get filterErrors => t('Issues', '异常');
  String get filterRouting => t('Routing', '路由');
  String get copyLog => t('Copy', '复制');
  String get exportLog => t('Export', '导出');
  String get clearLog => t('Clear', '清空');
  String get confirmClearLog => t('Tap again to clear', '再次点击确认清空');
  String get noActivity => t('No activity recorded yet.', '暂无连接日志。');
  String get copiedToast => t('Copied to clipboard', '已复制到剪贴板');
  String get exportedToast => t('Activity log exported', '日志已导出');

  String get daemonDisconnectedTitle => t('Background service unavailable', '后台服务未连接');
  String get daemonDisconnectedHint => t(
        'Ensure the Porta system service is running (sudo systemctl start porta-client).',
        '请确认 Porta 后台服务已启动 (sudo systemctl start porta-client)。',
      );
  String get retry => t('Retry', '重试');
  String get themeTooltip => t('Toggle light / dark theme', '切换浅色/深色主题');
  String get langTooltip => t('Switch language (EN / 中文)', '切换语言 (EN / 中文)');
  String get appSplitTitle => t('Per-app split tunneling', '分应用代理');
  String get appModeAll => t('All apps', '所有应用');
  String get appModeOnly => t('Only selected apps', '仅所选应用走代理');
  String get appModeExcept => t('Bypass selected apps', '绕过所选应用');
  String get selectApps => t('Choose apps', '选择应用');
  String get searchAppsHint => t('Search apps or package name...', '搜索应用或包名...');
  String get noAppsMatch => t('No matching apps found.', '未找到匹配的应用。');
  String get done => t('Done', '完成');
  String appsSelectedCount(int n) =>
      t('$n app${n == 1 ? '' : 's'} selected', '已选 $n 个应用');
  String get testLatency => t('Ping', '测速');
  String get testingLatency => t('Pinging...', '测速中...');
  String get unreachable => t('Offline', '不可达');
  String get exitNodes => t('Exits', '节点');
  String get exitNodesTitle => t('Gateway nodes & latency', '节点延迟与首选出口');
  String get primaryExit => t('Primary', '首选');
  String get useAsPrimary => t('Prefer', '设为首选');
  String get autoBestExit => t('Auto fastest', '自动选最快');
  String get excludeRoutesLabel =>
      t('Bypass IP/CIDR routes (one per line)', '直连绕过 IP/网段（每行一条）');
  String get excludeRoutesHint =>
      t('e.g. 198.51.100.0/24 or 2001:db8::/32', '例如 198.51.100.0/24 或 2001:db8::/32');
  String get excludeDomainsLabel =>
      t('Bypass domains (one per line)', '直连绕过域名（每行一个）');
  String get excludeDomainsHint =>
      t('e.g. corp.example.com or bank.cn', '例如 corp.example.com 或 bank.cn');
  String get excludeDomainsHelper => t(
        'Resolved to host IP routes at connect time; shared CDN IPs may also bypass.',
        '连接时解析为主机 IP 绕过路由；同享 CDN IP 的站点也会直连。',
      );
  String updateAvailableTitle(String version) =>
      t('Update available: v$version', '发现新版本：v$version');
  String get copyDownloadLink => t('Copy Portal URL', '复制下载链接');
  String get downloadLinkCopied =>
      t('Portal download URL copied to clipboard.', '已复制客户端下载页链接。');
  String get diagnosticsTitle => t('Network Diagnostics', '网络诊断');
  String get runDiagnostics => t('Diagnose', '网络诊断');
  String get rerunDiagnostics => t('Run again', '重新检测');
  String get runningDiagnostics =>
      t('Checking tunnel, gateways, and DNS...', '正在检测隧道、网关与 DNS...');
  String get copyDiagnostics => t('Copy Report', '复制诊断报告');
  String get diagnosticsCopied =>
      t('Redacted diagnostic report copied.', '已复制脱敏诊断报告。');
  String get trustedWifiSsidsLabel =>
      t('Trusted Wi-Fi SSIDs (auto-pause On-Demand)', '受信任 Wi-Fi 名称（自动断开按需连接）');
  String get trustedWifiSsidsHint =>
      t('One SSID per line, e.g. Home-WiFi', '每行一个 Wi-Fi 名称，例如 Home-WiFi');
  String get localProxyLabel =>
      t('Local HTTP/SOCKS5 proxy (optional)', '本地 HTTP/SOCKS5 代理端口（可选）');
  String get localProxyHint =>
      t('e.g. 127.0.0.1:1080 or 0.0.0.0:1080 for LAN', '例如 127.0.0.1:1080，局域网共享可填 0.0.0.0:1080');

  String statusLabel(String raw) {
    if (!isZh) return raw;
    switch (raw.toLowerCase()) {
      case 'connected':
        return '已连接';
      case 'connecting':
      case 'connecting...':
        return '正在连接';
      case 'disconnecting':
      case 'disconnecting...':
        return '正在断开';
      case 'disconnected':
        return '未连接';
      case 'ready':
        return '就绪';
      case 'reconnecting':
        return '正在重连';
      case 'signing in to network':
        return '网络认证暂停中';
      case 'network recovery available':
        return '可恢复网络';
      case 'action required':
        return '需要处理';
      default:
        return raw;
    }
  }
}
