const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const messages = {
  en: {
    tagline: "Private access, simply.",
    back: "Back",
    openLog: "Open connection log",
    switchTheme: "Switch theme",
    switchToLight: "Switch to light mode",
    switchToDark: "Switch to dark mode",
    switchToEnglish: "Switch to English",
    switchToChinese: "切换到简体中文",
    addProfile: "Add profile",
    connect: "Connect",
    disconnect: "Disconnect",
    copyAddress: "Copy tunnel address",
    copied: "Copied",
    connection: "Connection",
    traffic: "Real-time traffic",
    download: "Download",
    upload: "Upload",
    address: "Address",
    duration: "Duration",
    total: "Total",
    profiles: "VPN profiles",
    chooseConnection: "Choose a connection",
    emptyTitle: "Add your first profile",
    emptyDetail: "Enter the gateway and access token from your administrator.",
    log: "Log",
    connectionLog: "Connection log",
    logDetail: "Recent activity stays on this device.",
    filterLog: "Filter events…",
    copyLog: "Copy",
    logCopied: "Connection log copied.",
    logCopyFailed: "Could not access the clipboard.",
    restoreNetwork: "Restore network",
    export: "Export",
    clear: "Clear",
    confirmClear: "Confirm clear",
    logEmpty: "No activity yet.",
    logNoMatches: "No matching events.",
    profile: "Profile",
    editorDetail: "Porta automatically chooses the fastest secure transport.",
    quickSetup: "Quick setup",
    quickSetupHelp: "Paste a porta://profile link from your download page.",
    pasteSetup: "Paste setup",
    pasteInvalid: "Copy a porta://profile setup link first, then click Paste setup.",
    pasteClipboardBlocked: "Paste the porta://profile link directly into Gateway URL.",
    advancedOptions: "Advanced routing & backups",
    showToken: "Show token",
    hideToken: "Hide token",
    pillChinaDirect: "China Direct",
    pillFleet: "Fleet Auto",
    pillMtu: "MTU {mtu}",
    pillSplitTunnel: "Split · {count}",
    pillDirectPeers: "{count} direct",
    pillTransport: "Transport: {transport}",
    tagFleet: "Fleet",
    tagChinaDirect: "CN",
    profileName: "Profile name",
    profileNamePlaceholder: "Home, work, travel…",
    gateway: "Gateway URL",
    backupGateways: "Backup gateways",
    backupGatewaysPlaceholder: "Optional, one per line: gateways that share this account",
    relayAddress: "Relay address",
    relayAddressPlaceholder: "Optional IP:port of a relay to the gateway",
    relayNeedsOneGateway: "A relay forwards to one gateway. Remove the backup gateways or the relay.",
    invalidRelay: "Enter the relay as an IP address and port, such as 203.0.113.7:8443.",
    allowLan: "Allow local network",
    allowLanHelp: "Keep printers, file shares and media players on this network reachable while everything else uses the tunnel. DNS still uses the tunnel.",
    connectAtLogin: "Connect automatically",
    connectAtLoginHelp: "Connect this profile when you sign in to Windows. Only one profile can connect automatically.",
    connectAtLoginHelpLinux: "Connect this profile when this computer starts. Only one profile can connect automatically.",
    accessToken: "Access token",
    accessTokenPlaceholder: "Paste the token from your administrator",
    tokenHelpNew: "Stored securely for this Windows account.",
    tokenHelpNewLinux: "Stored by the Porta service in a file only root can read.",
    tokenHelpEdit: "Leave blank to keep the current protected token.",
    delete: "Delete",
    confirmDelete: "Confirm delete",
    cancel: "Cancel",
    save: "Save",
    dismiss: "Dismiss",
    editProfile: "Edit {name}",
    selectProfile: "Select {name}",
    connectProfile: "Connect {name}",
    disconnectProfile: "Disconnect {name}",
    addProfileTitle: "Add profile",
    editProfileTitle: "Edit profile",
    idle: "Idle",
    live: "Live",
    noAddress: "—",
    receivedSent: "{received} ↓ · {sent} ↑",
    savedTo: "Log saved to {path}",
    logCleared: "Connection log cleared.",
    disconnected: "Disconnected",
    ready: "Ready",
    connecting: "Connecting",
    connected: "Connected",
    reconnecting: "Reconnecting",
    disconnecting: "Disconnecting",
    configuringNetwork: "Configuring network",
    recoveringNetwork: "Recovering network",
    restoringNetwork: "Restoring network",
    recoveryAvailable: "Network recovery available",
    connectionError: "Connection error",
    recoveryFailed: "Network recovery failed",
    actionRequired: "Action required",
    selectedProfile: "Selected profile",
    autoReconnect: "Auto reconnect enabled",
    chooseProfile: "Choose a profile to connect.",
    addProfileDetail: "Add a profile to connect.",
    profileReady: "{name} · {server}",
    accountExpiredDenied: "This account has expired. Ask your administrator to renew it.",
    quotaExceededDenied: "This account has used its monthly data allowance. Access resumes next month or when your administrator raises it.",
    devicePendingDenied: "This device is waiting for administrator approval. Connect again once it is approved.",
    enrollmentClosedDenied: "This account accepts no new devices. Ask your administrator to allow enrollment.",
    deviceDeniedDenied: "Your administrator has not allowed this device to connect.",
    clientOutdatedDenied: "This version of Porta is too old for the gateway. Install the latest version from the downloads page.",
    hardwareRequiredDenied: "This account accepts only devices whose key is protected by secure hardware, and this device could not prove that. Ask your administrator.",
    accountExpires: "Access until {date}",
    fullTunnel: "All traffic goes through the gateway",
    splitTunnel: "Split tunnel · {count} networks via the gateway",
    splitTunnelDns: "Split tunnel · {count} networks via the gateway · DNS for {domains}",
    directPeers: "{count} devices reached directly",
    accountExpiresSoon: "Access ends {date}",
    quotaUsage: "{used} of {total} used this month",
    quotaAllowance: "{total} monthly allowance",
    speedLimit: "Speed limited to {rate} Mbit/s",
    establishingTunnel: "Establishing a secure tunnel…",
    configuringTunnel: "Applying private routes, DNS, and tunnel MTU…",
    connectedH3: "HTTP/3 MASQUE · fast and resilient · MTU {mtu}",
    connectedH2: "4-lane HTTP/2 fallback · encrypted · MTU {mtu}",
    connectedWs: "WebSocket rescue · CDN-compatible · MTU {mtu}",
    connectedAuto: "Encrypted tunnel active · MTU {mtu}",
    manifestGateway: "Auto-discovered gateways",
    reconnectingDetail: "The network changed; restoring the secure tunnel…",
    signInRequired: "Network sign-in required",
    signInRequiredDetail: "This network is holding the connection to the gateway. If it has a sign-in page, choose Sign in to network.",
    pausingProtection: "Pausing protection",
    pausingProtectionDetail: "Lifting leak protection for network sign-in…",
    pausedForSignIn: "Paused for network sign-in",
    pausedForSignInDetail: "Sign in to the network in your browser. Porta reconnects once the gateway is reachable, or in {time}.",
    signInNetwork: "Sign in to network",
    reconnectNow: "Reconnect now",
    disconnectingDetail: "Restoring normal network access…",
    recoveryDetail: "Reconnect to resume protection, or restore normal connectivity.",
    recoveryActive: "Resuming retained fail-closed protection…",
    networkRestored: "Normal network access has been restored.",
    recoveryPending: "Network recovery remains pending.",
    invalidServer: "Enter a valid HTTPS gateway URL.",
    httpsOriginRequired: "The gateway must be an HTTPS origin without a path, query, or credentials.",
    nameRequired: "Enter a profile name.",
    tokenRequired: "Enter an access token.",
  },
  "zh-CN": {
    tagline: "简单、安全地访问私有网络。",
    back: "返回",
    openLog: "打开连接日志",
    switchTheme: "切换外观主题",
    switchToLight: "切换到浅色模式",
    switchToDark: "切换到深色模式",
    switchToEnglish: "Switch to English",
    switchToChinese: "切换到简体中文",
    addProfile: "添加配置",
    connect: "连接",
    disconnect: "断开",
    copyAddress: "复制隧道地址",
    copied: "已复制",
    connection: "连接",
    traffic: "实时流量",
    download: "下载",
    upload: "上传",
    address: "地址",
    duration: "时长",
    total: "总计",
    profiles: "VPN 配置",
    chooseConnection: "选择连接",
    emptyTitle: "添加第一个配置",
    emptyDetail: "输入管理员提供的网关地址和访问令牌。",
    log: "日志",
    connectionLog: "连接日志",
    logDetail: "最近的活动仅保存在此设备上。",
    filterLog: "筛选事件…",
    copyLog: "复制",
    logCopied: "连接日志已复制。",
    logCopyFailed: "无法访问剪贴板。",
    restoreNetwork: "恢复网络",
    export: "导出",
    clear: "清除",
    confirmClear: "确认清除",
    logEmpty: "暂无活动。",
    logNoMatches: "没有匹配的事件。",
    profile: "配置",
    editorDetail: "Porta 会自动选择速度最快的安全传输方式。",
    quickSetup: "快速导入",
    quickSetupHelp: "粘贴下载页面上的 porta://profile 链接。",
    pasteSetup: "粘贴设置",
    pasteInvalid: "请先复制 porta://profile 链接，再点击粘贴设置。",
    pasteClipboardBlocked: "请直接将 porta://profile 链接粘贴到“网关地址”输入框。",
    advancedOptions: "高级路由与备用网关",
    showToken: "显示令牌",
    hideToken: "隐藏令牌",
    pillChinaDirect: "国内直连",
    pillFleet: "节点自动发现",
    pillMtu: "MTU {mtu}",
    pillSplitTunnel: "分流 · {count}",
    pillDirectPeers: "{count} 台直连",
    pillTransport: "传输：{transport}",
    tagFleet: "集群",
    tagChinaDirect: "直连",
    profileName: "配置名称",
    profileNamePlaceholder: "家庭、工作、旅行…",
    gateway: "网关地址",
    backupGateways: "备用网关",
    backupGatewaysPlaceholder: "可选，每行一个：共享此账户的网关",
    relayAddress: "中继地址",
    relayAddressPlaceholder: "可选：转发到网关的中继 IP:端口",
    relayNeedsOneGateway: "中继只能转发到一个网关。请移除备用网关或中继。",
    invalidRelay: "请输入中继的 IP 地址和端口，例如 203.0.113.7:8443。",
    allowLan: "允许访问本地网络",
    allowLanHelp: "其他流量经由隧道时，仍可访问此网络上的打印机、文件共享和媒体设备。DNS 仍经由隧道。",
    connectAtLogin: "自动连接",
    connectAtLoginHelp: "登录 Windows 时连接此配置。只能有一个配置自动连接。",
    connectAtLoginHelpLinux: "此电脑启动时连接此配置。只能有一个配置自动连接。",
    accessToken: "访问令牌",
    accessTokenPlaceholder: "粘贴管理员提供的令牌",
    tokenHelpNew: "令牌将为当前 Windows 账户安全存储。",
    tokenHelpNewLinux: "令牌由 Porta 服务保存在仅 root 可读的文件中。",
    tokenHelpEdit: "留空可继续使用当前受保护的令牌。",
    delete: "删除",
    confirmDelete: "确认删除",
    cancel: "取消",
    save: "保存",
    dismiss: "关闭",
    editProfile: "编辑 {name}",
    selectProfile: "选择 {name}",
    connectProfile: "连接 {name}",
    disconnectProfile: "断开 {name}",
    addProfileTitle: "添加配置",
    editProfileTitle: "编辑配置",
    idle: "空闲",
    live: "实时",
    noAddress: "—",
    receivedSent: "{received} ↓ · {sent} ↑",
    savedTo: "日志已保存到 {path}",
    logCleared: "连接日志已清除。",
    disconnected: "已断开",
    ready: "就绪",
    connecting: "正在连接",
    connected: "已连接",
    reconnecting: "正在重新连接",
    disconnecting: "正在断开",
    configuringNetwork: "正在配置网络",
    recoveringNetwork: "正在恢复网络",
    restoringNetwork: "正在恢复网络",
    recoveryAvailable: "可以恢复网络",
    connectionError: "连接错误",
    recoveryFailed: "网络恢复失败",
    actionRequired: "需要处理",
    selectedProfile: "已选择",
    autoReconnect: "已启用自动重连",
    chooseProfile: "选择一个配置以建立连接。",
    addProfileDetail: "添加配置后即可连接。",
    profileReady: "{name} · {server}",
    accountExpiredDenied: "此账户已过期，请联系管理员续期。",
    quotaExceededDenied: "此账户已用完本月流量额度。下月恢复，或请管理员提高额度。",
    devicePendingDenied: "此设备正在等待管理员批准。批准后请重新连接。",
    enrollmentClosedDenied: "此账户不再接受新设备，请联系管理员开放注册。",
    deviceDeniedDenied: "管理员未允许此设备连接。",
    clientOutdatedDenied: "此版本的 Porta 过旧，网关不再允许连接。请从下载页面安装最新版本。",
    hardwareRequiredDenied: "此账户只接受密钥受安全硬件保护的设备，而此设备无法证明这一点。请联系管理员。",
    accountExpires: "可使用至 {date}",
    fullTunnel: "所有流量均经由网关",
    splitTunnel: "分流模式 · {count} 个网络经由网关",
    splitTunnelDns: "分流模式 · {count} 个网络经由网关 · {domains} 使用隧道 DNS",
    directPeers: "{count} 台设备直连",
    accountExpiresSoon: "将于 {date} 到期",
    quotaUsage: "本月已用 {used} / {total}",
    quotaAllowance: "每月额度 {total}",
    speedLimit: "限速 {rate} Mbit/s",
    establishingTunnel: "正在建立安全隧道…",
    configuringTunnel: "正在应用私有路由、DNS 和隧道 MTU…",
    connectedH3: "HTTP/3 MASQUE · 快速且稳定 · MTU {mtu}",
    connectedH2: "4 通道 HTTP/2 备用连接 · 已加密 · MTU {mtu}",
    connectedWs: "WebSocket 穿透通道 · 兼容 CDN · MTU {mtu}",
    connectedAuto: "加密隧道已启用 · MTU {mtu}",
    manifestGateway: "自动发现网关",
    reconnectingDetail: "网络已变化，正在恢复安全隧道…",
    signInRequired: "需要登录网络",
    signInRequiredDetail: "此网络拦截了与网关的连接。如果它有登录页面，请选择“登录网络”。",
    pausingProtection: "正在暂停保护",
    pausingProtectionDetail: "正在暂时解除防泄漏保护以登录网络…",
    pausedForSignIn: "已暂停以登录网络",
    pausedForSignInDetail: "请在浏览器中登录此网络。网关可访问后 Porta 会立即重新连接，最迟在 {time} 后。",
    signInNetwork: "登录网络",
    reconnectNow: "立即重新连接",
    disconnectingDetail: "正在恢复正常网络访问…",
    recoveryDetail: "重新连接可恢复保护，也可以直接恢复正常网络。",
    recoveryActive: "正在恢复保留的防泄漏保护…",
    networkRestored: "正常网络访问已恢复。",
    recoveryPending: "网络仍在等待恢复。",
    invalidServer: "请输入有效的 HTTPS 网关地址。",
    httpsOriginRequired: "网关必须是没有路径、查询参数或凭据的 HTTPS 来源。",
    nameRequired: "请输入配置名称。",
    tokenRequired: "请输入访问令牌。",
  },
};

const statusKeys = {
  "Action required": "actionRequired",
  "Configuring network": "configuringNetwork",
  Connected: "connected",
  Connecting: "connecting",
  "Connection error": "connectionError",
  Disconnected: "disconnected",
  Disconnecting: "disconnecting",
  "Network recovery available": "recoveryAvailable",
  "Network recovery failed": "recoveryFailed",
  Ready: "ready",
  Reconnecting: "reconnecting",
  "Network sign-in required": "signInRequired",
  "Pausing protection": "pausingProtection",
  "Paused for network sign-in": "pausedForSignIn",
  "Recovering network": "recoveringNetwork",
  "Restoring network": "restoringNetwork",
};

const profileStatusKeys = {
  "Auto reconnect enabled": "autoReconnect",
  "Selected profile": "selectedProfile",
  Ready: "ready",
};

const numberFormats = new Map();

const state = {
  snapshot: null,
  pendingSnapshot: null,
  snapshotFrame: 0,
  view: "home",
  language: initialLanguage(),
  theme: initialTheme(),
  editorProfile: null,
  tokenVisible: false,
  activityFilter: "",
  copyAddressTimer: 0,
  deleteArmed: false,
  deleteTimer: 0,
  clearArmed: false,
  clearTimer: 0,
  messageTimer: 0,
  pendingAction: "",
  pendingProfileId: "",
  profileSignature: "",
  activitySignature: null,
  downloadHistory: Array(60).fill(0),
  uploadHistory: Array(60).fill(0),
  chartFrame: 0,
};

const $ = (id) => document.getElementById(id);

function initialTheme() {
  try {
    const saved = localStorage.getItem("porta.theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch (_) {
  }
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

function applyTheme(theme, persist = false) {
  state.theme = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = state.theme;
  if (persist) {
    try {
      localStorage.setItem("porta.theme", state.theme);
    } catch (_) {
    }
  }
  const isLight = state.theme === "light";
  $("theme-icon-dark")?.classList.toggle("hidden", isLight);
  $("theme-icon-light")?.classList.toggle("hidden", !isLight);
  const label = t(isLight ? "switchToDark" : "switchToLight");
  $("theme-action")?.setAttribute("aria-label", label);
  if ($("theme-action")) $("theme-action").title = label;
  scheduleChart();
}

function initialLanguage() {
  try {
    const saved = localStorage.getItem("porta.language");
    if (saved === "en" || saved === "zh-CN") return saved;
  } catch (_) {
  }
  return navigator.languages?.some((value) => value.toLowerCase().startsWith("zh"))
    ? "zh-CN"
    : "en";
}

function t(key, values = {}) {
  const template = messages[state.language][key] ?? messages.en[key] ?? key;
  return Object.entries(values).reduce(
    (value, [name, replacement]) => value.split(`{${name}}`).join(String(replacement)),
    template,
  );
}

function setText(id, value) {
  const element = $(id);
  if (element && element.textContent !== value) element.textContent = value;
}

function applyStaticTranslations() {
  document.documentElement.lang = state.language;
  document.querySelectorAll("[data-i18n]").forEach((element) => {
    element.textContent = t(element.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
    element.placeholder = t(element.dataset.i18nPlaceholder);
  });
  document.querySelectorAll("[data-i18n-aria-label]").forEach((element) => {
    element.setAttribute("aria-label", t(element.dataset.i18nAriaLabel));
  });
  document.querySelectorAll("[data-i18n-title]").forEach((element) => {
    element.title = t(element.dataset.i18nTitle);
  });
  const switchTo = state.language === "en" ? "switchToChinese" : "switchToEnglish";
  $("language-action").textContent = state.language === "en" ? "中" : "EN";
  $("language-action").setAttribute("aria-label", t(switchTo));
  $("language-action").title = t(switchTo);
  const themeLabel = t(state.theme === "light" ? "switchToDark" : "switchToLight");
  $("theme-action")?.setAttribute("aria-label", themeLabel);
  if ($("theme-action")) $("theme-action").title = themeLabel;
  updateTokenToggle();
}

function setLanguage(language, persist = true) {
  state.language = language === "zh-CN" ? "zh-CN" : "en";
  if (persist) {
    try {
      localStorage.setItem("porta.language", state.language);
    } catch (_) {
    }
  }
  applyStaticTranslations();
  resetClearAction();
  resetDeleteAction();
  updateEditorLabels();
  state.profileSignature = "";
  state.activitySignature = "";
  if (state.snapshot) applySnapshot(state.snapshot, false);
}

function translateKnownError(message) {
  const value = String(message || "");
  if (value === "profile name is required") return t("nameRequired");
  if (value === "token is required for a new profile") return t("tokenRequired");
  if (value.startsWith("invalid server URL:")) return t("invalidServer");
  if (value === "server URL must be an HTTPS origin") return t("httpsOriginRequired");
  return value;
}

async function call(name, ...args) {
  const commands = {
    Snapshot: ["snapshot", {}],
    SelectProfile: ["select_profile", { id: args[0] }],
    SaveProfile: ["save_profile", { input: args[0] }],
    DeleteProfile: ["delete_profile", { id: args[0] }],
    Connect: ["connect", { id: args[0] }],
    Disconnect: ["disconnect", {}],
    RestoreNetwork: ["restore_network", {}],
    SignInNetwork: ["sign_in_network", {}],
    ClearActivity: ["clear_activity", {}],
    SaveActivityLog: ["save_activity_log", {}],
  };
  const [command, parameters] = commands[name];
  try {
    const result = await invoke(command, parameters);
    hideError();
    return result;
  } catch (error) {
    const message = translateKnownError(error?.message || String(error));
    showError(message);
    throw new Error(message, { cause: error });
  }
}

function showError(message) {
  setText("error-text", message);
  $("error-banner").classList.remove("hidden");
}

function hideError() {
  $("error-banner").classList.add("hidden");
}

async function performAction(key, profileId, action) {
  if (state.pendingAction) return { ok: false };
  state.pendingAction = key;
  state.pendingProfileId = profileId || "";
  updatePendingState();
  try {
    return { ok: true, value: await action() };
  } catch (error) {
    return { ok: false, error };
  } finally {
    state.pendingAction = "";
    state.pendingProfileId = "";
    updatePendingState();
  }
}

function updatePendingState() {
  state.profileSignature = "";
  renderProfilesIfNeeded();
  const busy = Boolean(state.pendingAction);
  $("profile-form").querySelectorAll("input, textarea, button").forEach((element) => {
    element.disabled = busy;
  });
  $("language-action").disabled = busy;
  updateHeroAction();
  updateSignInActions();
  $("restore-action").disabled =
    busy || !state.snapshot?.recoveryAvailable || state.snapshot?.running ||
    state.snapshot?.restoring;
  const hasActivity = Boolean(state.snapshot?.activity?.length);
  $("copy-log-action").disabled = busy || !hasActivity;
  $("export-action").disabled = busy || !hasActivity;
  $("clear-action").disabled = busy || !hasActivity;
}

function setView(view) {
  state.view = view === "activity" || view === "editor" ? view : "home";
  $("home-view").classList.toggle("hidden", state.view !== "home");
  $("activity-view").classList.toggle("hidden", state.view !== "activity");
  $("editor-view").classList.toggle("hidden", state.view !== "editor");
  $("activity-action").classList.toggle("hidden", state.view !== "home");
  $("home-action").classList.toggle("hidden", state.view === "home");
  $("add-action").classList.toggle(
    "hidden",
    state.view !== "home" || Boolean(state.snapshot?.startupBlocked),
  );
  window.scrollTo({ top: 0, behavior: "instant" });
}

function queueSnapshot(snapshot) {
  if (!snapshot) return;
  state.pendingSnapshot = snapshot;
  if (state.snapshotFrame) return;
  state.snapshotFrame = requestAnimationFrame(() => {
    state.snapshotFrame = 0;
    const next = state.pendingSnapshot;
    state.pendingSnapshot = null;
    applySnapshot(next, true);
  });
}

function applySnapshot(snapshot, recordTraffic) {
  if (!snapshot) return;
  const previous = state.snapshot;
  state.snapshot = snapshot;

  const status = t(statusKeys[snapshot.status] || "") || snapshot.status;
  setText("status-text", status);
  setText("status-detail", localizedDetail(snapshot));
  renderAccount(snapshot);
  renderRouting(snapshot);
  const tone = snapshot.tone === "connected"
    ? "connected"
    : snapshot.tone === "warning"
      ? "connecting"
      : snapshot.tone === "danger"
        ? "error"
        : "";
  $("status-icon").className = `status-icon ${tone}`.trim();
  $("status-card").className = `status-card ${tone}`.trim();
  renderStatusPills(snapshot);
  updateHeroAction();
  const versionBadge = $("log-version");
  if (versionBadge) {
    const versionText = snapshot.version ? `Porta v${snapshot.version}` : "";
    versionBadge.textContent = versionText;
    versionBadge.classList.toggle("hidden", !versionText);
  }
  $("traffic-card").classList.toggle("hidden", snapshot.startupBlocked);
  $("profiles-section").classList.toggle("hidden", snapshot.startupBlocked);
  $("add-action").classList.toggle(
    "hidden",
    snapshot.startupBlocked || state.view !== "home",
  );

  const totalsChanged = previous &&
    (previous.bytesDownloaded !== snapshot.bytesDownloaded ||
      previous.bytesUploaded !== snapshot.bytesUploaded);
  renderTraffic(snapshot, Boolean(recordTraffic && totalsChanged));
  renderProfilesIfNeeded();
  renderActivityIfNeeded();
  updateRecoveryAction();
  updateSignInActions();
  updateDuration();
}

function makePill(text, tone = "") {
  const pill = document.createElement("span");
  pill.className = tone ? `meta-pill ${tone}` : "meta-pill";
  pill.textContent = text;
  return pill;
}

function activeOrSelectedProfile(snapshot) {
  const profiles = snapshot?.profiles || [];
  if (!profiles.length) return null;
  return profiles.find((p) => p.active) ||
    profiles.find((p) => p.id === snapshot.selectedProfileId) ||
    profiles[0];
}

function renderStatusPills(snapshot) {
  const container = $("status-pills");
  if (!container) return;
  const pills = [];
  const profile = activeOrSelectedProfile(snapshot);
  if (snapshot.connected) {
    if (snapshot.mtu) pills.push(makePill(t("pillMtu", { mtu: snapshot.mtu }), "accent"));
    if (profile?.manifestSources?.length) pills.push(makePill(t("pillFleet"), "blue"));
    if (profile?.bypassChina) pills.push(makePill(t("pillChinaDirect"), "accent"));
    const routes = snapshot.splitRoutes || [];
    if (routes.length) pills.push(makePill(t("pillSplitTunnel", { count: routes.length })));
    const direct = snapshot.directPeers || [];
    if (direct.length) pills.push(makePill(t("pillDirectPeers", { count: direct.length }), "blue"));
  } else if (profile && !snapshot.startupBlocked) {
    if (profile.manifestSources?.length) pills.push(makePill(t("pillFleet"), "blue"));
    if (profile.bypassChina) pills.push(makePill(t("pillChinaDirect"), "accent"));
  }
  container.replaceChildren(...pills);
  container.classList.toggle("hidden", pills.length === 0);
}

function updateHeroAction() {
  const button = $("hero-connect");
  if (!button) return;
  const snapshot = state.snapshot;
  const profile = activeOrSelectedProfile(snapshot);
  const visible = Boolean(snapshot && !snapshot.startupBlocked && profile);
  button.classList.toggle("hidden", !visible);
  if (!visible) return;
  const active = Boolean(snapshot.running);
  button.classList.toggle("active", active);
  button.textContent = t(active ? "disconnect" : "connect");
  button.setAttribute(
    "aria-label",
    t(active ? "disconnectProfile" : "connectProfile", { name: profile.name }),
  );
  button.disabled = Boolean(state.pendingAction) || Boolean(snapshot.restoring) ||
    Boolean(snapshot.disconnecting);
}

// Account limits the gateway reported for the current connection.
function accountSummary(snapshot) {
  if (!snapshot.connected) return { text: "", warning: false };
  const parts = [];
  let warning = false;
  if (snapshot.accountExpiresAt) {
    const expires = new Date(snapshot.accountExpiresAt * 1000);
    const soon = expires.getTime() - Date.now() < 7 * 86400000;
    warning ||= soon;
    const date = new Intl.DateTimeFormat(state.language, { dateStyle: "medium" }).format(expires);
    parts.push(t(soon ? "accountExpiresSoon" : "accountExpires", { date }));
  }
  if (snapshot.quotaBytes) {
    if (snapshot.quotaUsedBytes == null) {
      parts.push(t("quotaAllowance", { total: formatBytes(snapshot.quotaBytes) }));
    } else {
      warning ||= snapshot.quotaUsedBytes >= snapshot.quotaBytes * 0.9;
      parts.push(t("quotaUsage", {
        used: formatBytes(snapshot.quotaUsedBytes),
        total: formatBytes(snapshot.quotaBytes),
      }));
    }
  }
  if (snapshot.rateLimitKbps) {
    const rate = new Intl.NumberFormat(state.language, { maximumFractionDigits: 3 })
      .format(snapshot.rateLimitKbps / 1000);
    parts.push(t("speedLimit", { rate }));
  }
  return { text: parts.join(" · "), warning };
}

function renderAccount(snapshot) {
  const { text, warning } = accountSummary(snapshot);
  const element = $("account-detail");
  setText("account-detail", text);
  element.classList.toggle("hidden", !text);
  element.classList.toggle("warning", warning);
}

// Which destinations the gateway tunnels for the current connection.
function renderRouting(snapshot) {
  const element = $("routing-detail");
  const routes = snapshot.splitRoutes || [];
  const domains = snapshot.splitDnsDomains || [];
  let text = "";
  if (snapshot.connected) {
    if (!routes.length) text = t("fullTunnel");
    else if (domains.length) text = t("splitTunnelDns", { count: routes.length, domains: domains.join(", ") });
    else text = t("splitTunnel", { count: routes.length });
    const direct = snapshot.directPeers || [];
    if (direct.length) text += " · " + t("directPeers", { count: direct.length });
  }
  setText("routing-detail", text);
  element.title = routes.concat(snapshot.directPeers || []).join("\n");
  element.classList.toggle("hidden", !text);
}

function localizedDetail(snapshot) {
  if (snapshot.startupBlocked) return snapshot.detail;
  const selected = snapshot.profiles?.find((profile) => profile.id === snapshot.selectedProfileId);
  switch (snapshot.status) {
    case "Disconnected":
      return snapshot.profiles?.length ? t("chooseProfile") : t("addProfileDetail");
    case "Ready":
      return selected
        ? t("profileReady", { name: selected.name, server: cleanServer(selected.serverUrl, selected) })
        : t("chooseProfile");
    case "Connecting":
      return t("establishingTunnel");
    case "Configuring network":
      return t("configuringTunnel");
    case "Connected":
      if (snapshot.transport === "h3") return t("connectedH3", { mtu: snapshot.mtu });
      if (snapshot.transport === "h2") return t("connectedH2", { mtu: snapshot.mtu });
      if (snapshot.transport === "ws") return t("connectedWs", { mtu: snapshot.mtu });
      return t("connectedAuto", { mtu: snapshot.mtu });
    case "Reconnecting":
      return t("reconnectingDetail");
    case "Network sign-in required":
      return t("signInRequiredDetail");
    case "Pausing protection":
      return t("pausingProtectionDetail");
    case "Paused for network sign-in":
      return t("pausedForSignInDetail", { time: signInRemaining(snapshot) });
    case "Disconnecting":
    case "Restoring network":
      return t("disconnectingDetail");
    case "Network recovery available":
      return t("recoveryDetail");
    case "Recovering network":
      return t("recoveryActive");
    default:
      if (snapshot.accountDenial === "account-expired") return t("accountExpiredDenied");
      if (snapshot.accountDenial === "quota-exceeded") return t("quotaExceededDenied");
      if (snapshot.accountDenial === "device-pending") return t("devicePendingDenied");
      if (snapshot.accountDenial === "enrollment-closed") return t("enrollmentClosedDenied");
      if (snapshot.accountDenial === "device-denied") return t("deviceDeniedDenied");
      if (snapshot.accountDenial === "client-outdated") return t("clientOutdatedDenied");
      if (snapshot.accountDenial === "hardware-required") return t("hardwareRequiredDenied");
      if (snapshot.detail === "Normal network access has been restored.") return t("networkRestored");
      if (snapshot.detail === "Network recovery remains pending.") return t("recoveryPending");
      return snapshot.detail;
  }
}

function applyTraffic(traffic) {
  if (!traffic || !state.snapshot) return;
  Object.assign(state.snapshot, traffic);
  renderTraffic(state.snapshot, true);
}

function renderTraffic(traffic, recordSample) {
  setText("traffic-state", traffic.running ? t("live") : t("idle"));
  setText("download-rate", formatRate(traffic.downloadRate));
  setText("upload-rate", formatRate(traffic.uploadRate));
  const hasAddress = Boolean(traffic.address);
  setText("session-address", traffic.address || t("noAddress"));
  const copyButton = $("copy-address");
  if (copyButton) {
    copyButton.disabled = !hasAddress;
    copyButton.title = hasAddress ? t("copyAddress") : "";
    copyButton.setAttribute("aria-label", hasAddress ? t("copyAddress") : t("address"));
  }
  setText(
    "session-total",
    t("receivedSent", {
      received: formatBytes(traffic.bytesDownloaded),
      sent: formatBytes(traffic.bytesUploaded),
    }),
  );

  const badge = $("transport-badge");
  const transport = traffic.transport ? traffic.transport.toUpperCase() : "";
  badge.textContent = transport;
  badge.classList.toggle("hidden", !transport || !traffic.connected);

  if (!state.snapshot || !traffic.connected) {
    if (!traffic.running) {
      state.downloadHistory.fill(0);
      state.uploadHistory.fill(0);
    }
  }
  if (recordSample) {
    state.downloadHistory.shift();
    state.uploadHistory.shift();
    state.downloadHistory.push(traffic.running ? Number(traffic.downloadRate) || 0 : 0);
    state.uploadHistory.push(traffic.running ? Number(traffic.uploadRate) || 0 : 0);
  }
  scheduleChart();
}

function profileSignature() {
  const snapshot = state.snapshot;
  return JSON.stringify({
    language: state.language,
    pendingAction: state.pendingAction,
    pendingProfileId: state.pendingProfileId,
    running: snapshot?.running,
    restoring: snapshot?.restoring,
    disconnecting: snapshot?.disconnecting,
    profiles: snapshot?.profiles,
  });
}

function renderProfilesIfNeeded() {
  if (!state.snapshot) return;
  const signature = profileSignature();
  if (signature === state.profileSignature) return;
  state.profileSignature = signature;
  renderProfiles();
}

function renderProfiles() {
  const list = $("profiles");
  const profiles = state.snapshot?.profiles || [];
  $("empty-state").classList.toggle("hidden", profiles.length !== 0);
  list.classList.toggle("hidden", profiles.length === 0);
  const fragment = document.createDocumentFragment();

  for (const profile of profiles) {
    const card = document.createElement("article");
    card.className = "profile-card";
    card.classList.toggle("selected", profile.selected);
    card.classList.toggle("active", profile.active);
    card.tabIndex = 0;
    card.setAttribute("aria-label", t("selectProfile", { name: profile.name }));
    const selectCard = () => {
      if (state.pendingAction || state.snapshot?.running || profile.selected) return;
      void performAction("select", profile.id, async () => {
        applySnapshot(await call("SelectProfile", profile.id), false);
      });
    };
    card.addEventListener("click", selectCard);
    card.addEventListener("keydown", (event) => {
      if (event.target !== card) return;
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectCard();
      }
    });

    const avatar = document.createElement("span");
    avatar.className = "profile-avatar";
    avatar.textContent = firstLetter(profile.name);

    const copy = document.createElement("div");
    copy.className = "profile-copy";
    const nameRow = document.createElement("div");
    nameRow.className = "profile-name-row";
    const name = document.createElement("strong");
    name.className = "profile-name";
    name.textContent = profile.name;
    nameRow.append(name);
    if (profile.manifestSources?.length) {
      const tag = document.createElement("span");
      tag.className = "profile-tag";
      tag.textContent = t("tagFleet");
      nameRow.append(tag);
    }
    if (profile.bypassChina) {
      const tag = document.createElement("span");
      tag.className = "profile-tag";
      tag.textContent = t("tagChinaDirect");
      nameRow.append(tag);
    }
    const server = document.createElement("span");
    server.className = "profile-server";
    server.textContent = cleanServer(profile.serverUrl, profile);
    const status = document.createElement("span");
    status.className = "profile-status";
    status.classList.toggle("active", profile.active);
    status.textContent = localizedProfileStatus(profile);
    copy.append(nameRow, server, status);

    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "profile-edit";
    edit.disabled = Boolean(state.pendingAction) || state.snapshot.running || state.snapshot.restoring;
    edit.setAttribute("aria-label", t("editProfile", { name: profile.name }));
    edit.title = t("editProfile", { name: profile.name });
    edit.innerHTML =
      '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m4 15.8-.7 4.9 4.9-.7L19.6 8.6l-4.2-4.2L4 15.8Zm13.9-9-1.1 1.1-2.7-2.7 1.1-1.1a1.5 1.5 0 0 1 2.1 0l.6.6a1.5 1.5 0 0 1 0 2.1ZM6 16.7l7-7 2.7 2.7-7 7-3 .4.3-3.1Z"/></svg>';
    edit.addEventListener("click", (event) => {
      event.stopPropagation();
      openEditor(profile);
    });

    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "switch";
    toggle.classList.toggle("on", profile.active);
    toggle.classList.toggle("pending", state.pendingProfileId === profile.id);
    toggle.setAttribute("role", "switch");
    toggle.setAttribute(
      "aria-label",
      t(profile.active ? "disconnectProfile" : "connectProfile", { name: profile.name }),
    );
    toggle.setAttribute("aria-checked", profile.active ? "true" : "false");
    toggle.disabled = Boolean(state.pendingAction) || state.snapshot.restoring ||
      (state.snapshot.running && !profile.active);
    toggle.addEventListener("click", (event) => {
      event.stopPropagation();
      void toggleProfile(profile);
    });

    card.append(avatar, copy, edit, toggle);
    fragment.append(card);
  }
  list.replaceChildren(fragment);
}

function localizedProfileStatus(profile) {
  if (profile.active && state.snapshot?.disconnecting) return t("disconnecting");
  const key = statusKeys[profile.status] || profileStatusKeys[profile.status];
  return key ? t(key) : profile.status;
}

async function toggleProfile(profile) {
  await performAction(profile.active ? "disconnect" : "connect", profile.id, async () => {
    if (profile.active && state.snapshot.running) {
      await call("Disconnect");
      return;
    }
    if (!profile.selected) {
      applySnapshot(await call("SelectProfile", profile.id), false);
    }
    await call("Connect", profile.id);
  });
}

function openEditor(profile = null) {
  if (state.pendingAction) return;
  state.editorProfile = profile ? { ...profile } : null;
  state.tokenVisible = false;
  resetDeleteAction();
  $("profile-name").value = profile?.name || "";
  $("profile-server").value = profile ? (profile.serverUrl || "") : "https://";
  $("profile-backups").value = (profile?.backupServers || []).join("\n");
  $("profile-relay").value = profile?.relay || "";
  $("profile-allow-lan").checked = Boolean(profile?.allowLan);
  $("profile-connect-at-login").checked = Boolean(profile?.connectAtLogin);
  $("profile-token").value = "";
  $("profile-token").type = "password";
  updateTokenToggle();
  $("paste-banner")?.classList.toggle("hidden", Boolean(profile));
  const advanced = $("editor-advanced");
  if (advanced) {
    advanced.open = Boolean(profile?.backupServers?.length || profile?.relay);
  }
  renderEditorMeta();
  $("delete-profile").classList.toggle("hidden", !profile);
  $("editor-error").classList.add("hidden");
  updateEditorLabels();
  setView("editor");
  requestAnimationFrame(() => $("profile-name").focus());
}

function updateTokenToggle() {
  const input = $("profile-token");
  const button = $("toggle-token");
  if (!input || !button) return;
  input.type = state.tokenVisible ? "text" : "password";
  button.classList.toggle("revealed", state.tokenVisible);
  const label = t(state.tokenVisible ? "hideToken" : "showToken");
  button.setAttribute("aria-label", label);
  button.title = label;
}

function renderEditorMeta() {
  const container = $("editor-meta");
  if (!container) return;
  const pills = [];
  const raw = $("profile-server").value.trim().replace(/^https:\/\/(?=porta:\/\/)/i, "");
  if (raw.startsWith("porta://")) {
    try {
      const parsed = new URL(raw);
      if (parsed.searchParams.get("manifest") && parsed.searchParams.get("manifest_key")) {
        pills.push(makePill(t("pillFleet"), "blue"));
      }
      if (parsed.searchParams.get("bypass_china") === "1" || parsed.searchParams.get("bypass_china") === "true") {
        pills.push(makePill(t("pillChinaDirect"), "accent"));
      }
      const tr = (parsed.searchParams.get("transport") || "").trim();
      if (tr && tr !== "auto") {
        pills.push(makePill(t("pillTransport", { transport: tr.toUpperCase() })));
      }
    } catch (_) {}
  } else if (state.editorProfile) {
    if (state.editorProfile.manifestSources?.length) pills.push(makePill(t("pillFleet"), "blue"));
    if (state.editorProfile.bypassChina) pills.push(makePill(t("pillChinaDirect"), "accent"));
    if (state.editorProfile.transport && state.editorProfile.transport !== "auto") {
      pills.push(makePill(t("pillTransport", { transport: state.editorProfile.transport.toUpperCase() })));
    }
  }
  container.replaceChildren(...pills);
  container.classList.toggle("hidden", pills.length === 0);
}

async function pasteSetupFromClipboard() {
  if (!navigator.clipboard?.readText) {
    setText("editor-error", t("pasteClipboardBlocked"));
    $("editor-error").classList.remove("hidden");
    $("profile-server").focus();
    return;
  }
  let text = "";
  try {
    text = (await navigator.clipboard.readText()).trim();
  } catch (_) {
    setText("editor-error", t("pasteClipboardBlocked"));
    $("editor-error").classList.remove("hidden");
    $("profile-server").focus();
    return;
  }
  if (!text.startsWith("porta://")) {
    setText("editor-error", t("pasteInvalid"));
    $("editor-error").classList.remove("hidden");
    return;
  }
  $("editor-error").classList.add("hidden");
  $("profile-server").value = text;
  applyPortaUriPreview(text);
}

function applyPortaUriPreview(raw) {
  renderEditorMeta();
  if (!raw.startsWith("porta://")) return;
  try {
    const parsed = new URL(raw);
    if (!$("profile-name").value.trim()) {
      const fragment = decodeURIComponent((parsed.hash || "").replace(/^#/, "")).trim();
      const label = fragment || (parsed.searchParams.get("name") || "").trim();
      if (label) $("profile-name").value = label.slice(0, 80);
    }
    const relay = (parsed.searchParams.get("relay") || "").trim();
    if (relay && !$("profile-relay").value.trim()) {
      $("profile-relay").value = relay;
      if ($("editor-advanced")) $("editor-advanced").open = true;
    }
    const backups = parsed.searchParams.getAll("backup").map((v) => v.trim()).filter(Boolean);
    if (backups.length && !$("profile-backups").value.trim()) {
      $("profile-backups").value = backups.join("\n");
      if ($("editor-advanced")) $("editor-advanced").open = true;
    }
  } catch (_) {}
}

function updateEditorLabels() {
  setText("editor-title", t(state.editorProfile ? "editProfileTitle" : "addProfileTitle"));
  const newTokenHelp = state.snapshot?.platform === "linux" ? "tokenHelpNewLinux" : "tokenHelpNew";
  setText(
    "connect-at-login-help",
    t(state.snapshot?.platform === "linux" ? "connectAtLoginHelpLinux" : "connectAtLoginHelp"),
  );
  setText("token-help", t(state.editorProfile ? "tokenHelpEdit" : newTokenHelp));
  if (!state.deleteArmed) setText("delete-profile", t("delete"));
}

function closeEditor() {
  setView("home");
  state.editorProfile = null;
  resetDeleteAction();
  $("editor-error").classList.add("hidden");
}

function showActivityMessage(message) {
  window.clearTimeout(state.messageTimer);
  setText("activity-message", message);
  $("activity-message").classList.toggle("hidden", !message);
  if (message) {
    state.messageTimer = window.setTimeout(() => {
      $("activity-message").classList.add("hidden");
    }, 6000);
  }
}

function resetClearAction() {
  window.clearTimeout(state.clearTimer);
  state.clearArmed = false;
  setText("clear-action", t("clear"));
}

function resetDeleteAction() {
  window.clearTimeout(state.deleteTimer);
  state.deleteArmed = false;
  setText("delete-profile", t("delete"));
}

async function clearActivity() {
  if (!state.clearArmed) {
    state.clearArmed = true;
    setText("clear-action", t("confirmClear"));
    state.clearTimer = window.setTimeout(resetClearAction, 3500);
    return;
  }
  const outcome = await performAction("clear", "", () => call("ClearActivity"));
  resetClearAction();
  if (outcome.ok) showActivityMessage(t("logCleared"));
}

async function saveActivity() {
  const outcome = await performAction("export", "", () => call("SaveActivityLog"));
  if (outcome.ok && outcome.value) {
    showActivityMessage(t("savedTo", { path: outcome.value }));
  }
}

async function saveProfile(event) {
  event.preventDefault();
  const normalizedServer = $("profile-server").value.trim().replace(/^https:\/\/(?=porta:\/\/)/i, "");
  if (normalizedServer !== $("profile-server").value.trim()) {
    $("profile-server").value = normalizedServer;
  }
  const input = {
    id: state.editorProfile?.id || "",
    name: $("profile-name").value,
    serverUrl: normalizedServer,
    backupServers: $("profile-backups").value.split(/[\s,]+/).map((value) => value.trim()).filter(Boolean),
    transport: state.editorProfile?.transport || "auto",
    token: $("profile-token").value,
    allowLan: $("profile-allow-lan").checked,
    connectAtLogin: $("profile-connect-at-login").checked,
    relay: $("profile-relay").value.trim(),
  };
  const invalid = validateProfileInput(input);
  if (invalid) {
    setText("editor-error", invalid.message);
    $("editor-error").classList.remove("hidden");
    $(invalid.field).focus();
    return;
  }
  const outcome = await performAction("save", input.id, () => call("SaveProfile", input));
  if (!outcome.ok) {
    setText("editor-error", outcome.error?.message || String(outcome.error));
    $("editor-error").classList.remove("hidden");
    return;
  }
  queueSnapshot(outcome.value);
  closeEditor();
}

function validateProfileInput(input) {
  if (!input.name.trim()) return { field: "profile-name", message: t("nameRequired") };
  const rawServer = input.serverUrl.trim();
  const isPortaUri = rawServer.startsWith("porta://");
  let uriToken = "";
  if (isPortaUri) {
    try {
      const parsed = new URL(rawServer);
      const hasServer = Boolean((parsed.searchParams.get("server") || "").trim());
      const hasManifest = Boolean(
        (parsed.searchParams.get("manifest") || "").trim() &&
        (parsed.searchParams.get("manifest_key") || "").trim(),
      );
      if (!hasServer && !hasManifest) {
        return { field: "profile-server", message: t("invalidServer") };
      }
      uriToken = (parsed.searchParams.get("token") || "").trim();
    } catch (_) {
      return { field: "profile-server", message: t("invalidServer") };
    }
  } else if (rawServer === "" && state.editorProfile?.manifestSources?.length) {
    // Editing an existing manifest-backed profile without an explicit bootstrap server URL.
  } else {
    try {
      const url = new URL(rawServer);
      if (
        url.protocol !== "https:" ||
        !url.hostname ||
        url.username ||
        url.password ||
        (url.pathname !== "" && url.pathname !== "/") ||
        url.search ||
        url.hash
      ) {
        return { field: "profile-server", message: t("httpsOriginRequired") };
      }
    } catch (_) {
      return { field: "profile-server", message: t("invalidServer") };
    }
  }
  for (const backup of input.backupServers) {
    try {
      const url = new URL(backup);
      if (url.protocol !== "https:" || !url.hostname || (url.pathname !== "" && url.pathname !== "/")) {
        return { field: "profile-backups", message: t("httpsOriginRequired") };
      }
    } catch (_) {
      return { field: "profile-backups", message: t("invalidServer") };
    }
  }
  if (input.relay) {
    if (input.backupServers.length) return { field: "profile-relay", message: t("relayNeedsOneGateway") };
    // An IPv4 or bracketed IPv6 address with an optional port; the service
    // checks the address itself.
    if (!/^(\d{1,3}(\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)(:\d{1,5})?$/.test(input.relay)) {
      return { field: "profile-relay", message: t("invalidRelay") };
    }
  }
  if (!state.editorProfile && !input.token.trim() && !uriToken) {
    return { field: "profile-token", message: t("tokenRequired") };
  }
  return null;
}

async function deleteProfile() {
  if (!state.editorProfile) return;
  if (!state.deleteArmed) {
    state.deleteArmed = true;
    setText("delete-profile", t("confirmDelete"));
    state.deleteTimer = window.setTimeout(resetDeleteAction, 3500);
    return;
  }
  const outcome = await performAction(
    "delete",
    state.editorProfile.id,
    () => call("DeleteProfile", state.editorProfile.id),
  );
  if (outcome.ok) {
    queueSnapshot(outcome.value);
    closeEditor();
  }
}

function renderActivityIfNeeded() {
  const activity = state.snapshot?.activity || [];
  const filter = state.activityFilter.trim().toLowerCase();
  const signature = `${filter}\u0001${activity.join("\u0000")}`;
  if (signature === state.activitySignature) return;
  state.activitySignature = signature;
  const visible = filter
    ? activity.filter((line) => line.toLowerCase().includes(filter))
    : activity;
  const logEl = $("activity-log");
  const fragment = document.createDocumentFragment();
  for (const line of visible) {
    const span = document.createElement("span");
    const lower = line.toLowerCase();
    let cls = "log-line";
    if (/(error|failed|denied|rejected|blocked)/.test(lower)) cls += " error";
    else if (/(warn|reconnect|retry|timeout|lost|paused|sign-in)/.test(lower)) cls += " warn";
    else if (/(connected over|restored)/.test(lower)) cls += " success";
    span.className = cls;
    span.textContent = `${line}\n`;
    fragment.append(span);
  }
  logEl.replaceChildren(fragment);
  const emptyEl = $("activity-empty");
  emptyEl.textContent = activity.length === 0 ? t("logEmpty") : t("logNoMatches");
  emptyEl.classList.toggle("hidden", visible.length !== 0);
  $("copy-log-action").disabled = activity.length === 0 || Boolean(state.pendingAction);
  $("export-action").disabled = activity.length === 0 || Boolean(state.pendingAction);
  $("clear-action").disabled = activity.length === 0 || Boolean(state.pendingAction);
}

async function copyActivityLog() {
  const activity = state.snapshot?.activity || [];
  if (!activity.length || !navigator.clipboard?.writeText) {
    showActivityMessage(t("logCopyFailed"));
    return;
  }
  try {
    await navigator.clipboard.writeText(activity.join("\n"));
    showActivityMessage(t("logCopied"));
  } catch (_) {
    showActivityMessage(t("logCopyFailed"));
  }
}

async function copyTunnelAddress() {
  const address = state.snapshot?.address;
  if (!address || !navigator.clipboard?.writeText) return;
  try {
    await navigator.clipboard.writeText(address);
    const button = $("copy-address");
    if (!button) return;
    window.clearTimeout(state.copyAddressTimer);
    button.classList.add("copied");
    setText("session-address", t("copied"));
    state.copyAddressTimer = window.setTimeout(() => {
      button.classList.remove("copied");
      setText("session-address", state.snapshot?.address || t("noAddress"));
    }, 1500);
  } catch (_) {}
}

// The time left in a network sign-in pause, as m:ss.
function signInRemaining(snapshot) {
  const seconds = Math.max(0, Math.ceil((Date.parse(snapshot.signInUntil) - Date.now()) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

// Leak protection blocks a captive network's sign-in page, so offer a short
// pause while the tunnel cannot connect, and an early end to the pause.
function updateSignInActions() {
  const snapshot = state.snapshot;
  const paused = Boolean(snapshot?.signInUntil);
  const blocked = Boolean(snapshot) && !snapshot.startupBlocked && !snapshot.disconnecting &&
    !snapshot.restoring &&
    ((snapshot.running && !snapshot.connected) || (!snapshot.running && snapshot.recoveryAvailable));
  $("sign-in-actions").classList.toggle("hidden", !paused && !blocked);
  $("sign-in-action").classList.toggle("hidden", paused || !blocked);
  $("reconnect-action").classList.toggle("hidden", !paused);
  $("sign-in-action").disabled = Boolean(state.pendingAction);
  $("reconnect-action").disabled = Boolean(state.pendingAction);
}

function updateRecoveryAction() {
  const available = Boolean(state.snapshot?.recoveryAvailable);
  $("restore-action").classList.toggle("hidden", !available);
  $("restore-action").disabled =
    Boolean(state.pendingAction) || !available || state.snapshot?.running ||
    state.snapshot?.restoring;
}

function formatBytes(value = 0) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = Number(value) || 0;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit++;
  }
  const digits = unit === 0 ? 0 : 1;
  const key = `${state.language}:${digits}`;
  if (!numberFormats.has(key)) {
    numberFormats.set(key, new Intl.NumberFormat(state.language, {
      maximumFractionDigits: digits,
      minimumFractionDigits: digits,
    }));
  }
  return `${numberFormats.get(key).format(size)} ${units[unit]}`;
}

function formatRate(value = 0) {
  return `${formatBytes(value)}/s`;
}

function cleanServer(value = "", profile = null) {
  const cleaned = value.replace(/^https:\/\//i, "").replace(/\/$/, "");
  if (!cleaned && profile?.manifestSources?.length) return t("manifestGateway");
  return cleaned;
}

function firstLetter(value = "") {
  return Array.from(value.trim())[0]?.toUpperCase() || "P";
}

function updateDuration() {
  if (state.snapshot?.signInUntil) setText("status-detail", localizedDetail(state.snapshot));
  const connectedAt = state.snapshot?.connectedAt;
  if (!connectedAt) {
    setText("session-duration", "00:00");
    return;
  }
  const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(connectedAt)) / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  const remainder = seconds % 60;
  const values = hours > 0 ? [hours, minutes, remainder] : [minutes, remainder];
  setText(
    "session-duration",
    values.map((value) => String(value).padStart(2, "0")).join(":"),
  );
}

function scheduleChart() {
  if (state.chartFrame) return;
  state.chartFrame = requestAnimationFrame(() => {
    state.chartFrame = 0;
    drawChart();
  });
}

function drawChart() {
  const canvas = $("traffic-chart");
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  const scale = window.devicePixelRatio || 1;
  const pixelWidth = Math.max(1, Math.round(rect.width * scale));
  const pixelHeight = Math.max(1, Math.round(rect.height * scale));
  if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
    canvas.width = pixelWidth;
    canvas.height = pixelHeight;
  }
  const context = canvas.getContext("2d");
  context.setTransform(scale, 0, 0, scale, 0, 0);
  const width = rect.width;
  const height = rect.height;
  context.clearRect(0, 0, width, height);

  const isLight = state.theme === "light";
  context.strokeStyle = isLight ? "rgba(100, 116, 139, 0.14)" : "rgba(152, 169, 189, 0.10)";
  context.lineWidth = 1;
  context.setLineDash([4, 4]);
  for (let row = 1; row < 4; row++) {
    const y = Math.round((height / 4) * row) + 0.5;
    context.beginPath();
    context.moveTo(0, y);
    context.lineTo(width, y);
    context.stroke();
  }
  context.setLineDash([]);

  const rawMax = Math.max(0, ...state.downloadHistory, ...state.uploadHistory);
  const peakEl = $("chart-peak");
  if (peakEl) {
    peakEl.textContent = rawMax > 0 ? formatRate(rawMax) : "";
    peakEl.classList.toggle("hidden", rawMax <= 0);
  }
  const maximum = Math.max(1, rawMax);
  const running = Boolean(state.snapshot?.running);
  drawSeries(
    context,
    state.downloadHistory,
    maximum,
    width,
    height,
    isLight ? "#059669" : "#6ee7b7",
    isLight ? "rgba(5, 150, 105, 0.22)" : "rgba(110, 231, 183, 0.24)",
    running,
  );
  drawSeries(
    context,
    state.uploadHistory,
    maximum,
    width,
    height,
    isLight ? "#2563eb" : "#60a5fa",
    isLight ? "rgba(37, 99, 235, 0.14)" : "rgba(96, 165, 250, 0.15)",
    running,
  );
}

function traceSmoothCurve(context, points) {
  context.moveTo(points[0].x, points[0].y);
  for (let i = 1; i < points.length - 1; i++) {
    const midX = (points[i].x + points[i + 1].x) / 2;
    const midY = (points[i].y + points[i + 1].y) / 2;
    context.quadraticCurveTo(points[i].x, points[i].y, midX, midY);
  }
  const last = points[points.length - 1];
  context.lineTo(last.x, last.y);
}

function drawSeries(context, values, maximum, width, height, stroke, topFill, showDot) {
  const padRight = showDot ? 6 : 0;
  const drawWidth = Math.max(1, width - padRight);
  const points = values.map((value, index) => ({
    x: (index / Math.max(1, values.length - 1)) * drawWidth,
    y: height - 8 - (value / maximum) * (height - 20),
  }));
  const gradient = context.createLinearGradient(0, 8, 0, height);
  gradient.addColorStop(0, topFill);
  gradient.addColorStop(1, "rgba(0, 0, 0, 0)");

  context.beginPath();
  traceSmoothCurve(context, points);
  context.lineTo(drawWidth, height);
  context.lineTo(0, height);
  context.closePath();
  context.fillStyle = gradient;
  context.fill();

  context.beginPath();
  traceSmoothCurve(context, points);
  context.strokeStyle = stroke;
  context.lineWidth = 2;
  context.lineJoin = "round";
  context.lineCap = "round";
  context.stroke();

  if (showDot && values[values.length - 1] > 0) {
    const last = points[points.length - 1];
    context.beginPath();
    context.arc(last.x, last.y, 6, 0, Math.PI * 2);
    context.fillStyle = topFill;
    context.fill();
    context.beginPath();
    context.arc(last.x, last.y, 3, 0, Math.PI * 2);
    context.fillStyle = stroke;
    context.fill();
  }
}

async function initialise() {
  applyTheme(state.theme, false);
  applyStaticTranslations();
  setView("home");
  await listen("porta:snapshot", (event) => queueSnapshot(event.payload));
  await listen("porta:traffic", (event) => applyTraffic(event.payload));
  await listen("porta:view", (event) => setView(event.payload));
  queueSnapshot(await call("Snapshot"));
}

$("activity-action").addEventListener("click", () => setView("activity"));
$("home-action").addEventListener("click", () => {
  if (state.view === "editor") closeEditor();
  else setView("home");
});
$("theme-action").addEventListener("click", () => {
  applyTheme(state.theme === "light" ? "dark" : "light", true);
});
$("language-action").addEventListener("click", () => {
  setLanguage(state.language === "en" ? "zh-CN" : "en");
});
$("hero-connect").addEventListener("click", () => {
  const profile = activeOrSelectedProfile(state.snapshot);
  if (profile) void toggleProfile(profile);
});
$("copy-address").addEventListener("click", () => void copyTunnelAddress());
$("add-action").addEventListener("click", () => openEditor());
$("empty-add").addEventListener("click", () => openEditor());
$("editor-cancel").addEventListener("click", closeEditor);
$("paste-setup-action").addEventListener("click", () => void pasteSetupFromClipboard());
$("toggle-token").addEventListener("click", () => {
  state.tokenVisible = !state.tokenVisible;
  updateTokenToggle();
});
$("profile-server").addEventListener("input", () => {
  const normalized = $("profile-server").value.trim().replace(/^https:\/\/(?=porta:\/\/)/i, "");
  if (normalized !== $("profile-server").value.trim()) {
    $("profile-server").value = normalized;
  }
  applyPortaUriPreview(normalized);
});
$("activity-filter").addEventListener("input", (event) => {
  state.activityFilter = event.target.value || "";
  renderActivityIfNeeded();
});
$("copy-log-action").addEventListener("click", () => void copyActivityLog());
$("profile-form").addEventListener("submit", saveProfile);
$("delete-profile").addEventListener("click", deleteProfile);
$("error-dismiss").addEventListener("click", hideError);
$("restore-action").addEventListener("click", async () => {
  await performAction("restore", "", () => call("RestoreNetwork"));
});
$("sign-in-action").addEventListener("click", async () => {
  await performAction("sign-in", "", () => call("SignInNetwork"));
});
$("reconnect-action").addEventListener("click", async () => {
  const id = state.snapshot?.selectedProfileId || "";
  await performAction("connect", id, () => call("Connect", id));
});
$("clear-action").addEventListener("click", clearActivity);
$("export-action").addEventListener("click", saveActivity);
window.addEventListener("resize", scheduleChart);
window.addEventListener("keydown", (event) => {
  if (event.key !== "Escape" || state.view === "home") return;
  if (state.view === "editor") closeEditor();
  else setView("home");
});
window.setInterval(updateDuration, 1000);

initialise().catch((error) => showError(translateKnownError(error?.message || String(error))));
