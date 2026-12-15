(() => {
  'use strict';

  const PW = window.PortaWeb || {
    lang: 'en',
    t: (en) => en,
    onChange: () => {},
    applyI18n: () => {},
  };
  const t = (en, zh) => PW.t(en, zh);

  let clients = [];
  let filter = 'all';
  let expanded = new Set();
  let selectedClients = new Set();
  let refreshTimer = null;
  let idleClearTimer = null;
  let sessionExpired = false;
  let rawClientToken = '';
  let accessGeneration = 0;
  let accessController = null;
  let modalScroll = null;
  let activeAccessClient = '';
  let accessBundle = null;
  let accessQrMode = 'invite';
  let confirmResolver = null;
  let confirmRequiredMatch = '';
  let initialLimitsForm = null;
  let batchCreatedRows = [];
  let gatewayInfo = null;
  let me = null;
  let admins = [];
  let auditEvents = [];
  let openOverflowId = '';
  let bulkInFlight = false;
  let gatewayLoaded = false;

  const ALL_DIALOGS = [
    'client-dialog',
    'token-dialog',
    'admin-dialog',
    'totp-dialog',
    'subnets-dialog',
    'password-dialog',
    'confirm-dialog',
    'batch-dialog',
  ];

  const esc = s => String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));

  const isReplicaReadOnly = () => Boolean(gatewayInfo && gatewayInfo.federation && gatewayInfo.federation.role === 'replica');
  const isReadOnly = () => !me || !gatewayLoaded || me.role === 'viewer' || isReplicaReadOnly();

  function handleSessionExpired() {
    if (sessionExpired) return;
    sessionExpired = true;
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
    const banner = document.getElementById('session-banner');
    if (banner) {
      banner.hidden = false;
      banner.innerHTML =
        '<span class="gateway-dot"></span><div class="banner-body">' +
        '<div><strong>' + esc(t('Session expired', '登录会话已过期')) + '</strong> · ' +
        esc(t('Your administrator session ended. Sign in again to resume live updates.', '管理员会话已失效，请重新登录以恢复实时管理。')) +
        '</div><a class="primary banner-cta" href="/admin/sign-in">' + esc(t('Sign in again', '重新登录')) + '</a></div>';
    }
  }

  async function api(path, options = {}) {
    const r = await fetch(path, {
      ...options,
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    });
    if (r.status === 401) {
      handleSessionExpired();
      const err = new Error(t('Session expired. Please sign in again.', '会话已过期，请重新登录。'));
      err.status = 401;
      throw err;
    }
    if (r.status === 204) return null;
    const ct = (r.headers.get('content-type') || '').toLowerCase();
    // On the public portal, an expired session on GET /api/* falls through to
    // the 200 OK HTML landing page instead of returning 401. Never treat HTML
    // as an empty JSON payload or wipe the rendered table.
    if (!ct.includes('application/json')) {
      if (r.ok || r.status === 404) {
        handleSessionExpired();
        const err = new Error(t('Session expired. Please sign in again.', '会话已过期，请重新登录。'));
        err.status = 401;
        throw err;
      }
      const err = new Error(t('Request failed', '请求失败'));
      err.status = r.status;
      throw err;
    }
    const body = await r.json().catch(() => null);
    if (body === null) {
      const err = new Error(t('Invalid response from server', '服务器返回了无效响应'));
      err.status = r.status;
      throw err;
    }
    if (!r.ok) {
      const err = new Error(body.error || t('Request failed', '请求失败'));
      err.status = r.status;
      err.body = body;
      throw err;
    }
    return body;
  }

  function scheduleSecretIdleClear() {
    clearTimeout(idleClearTimer);
    idleClearTimer = setTimeout(() => {
      const tokenDlg = document.getElementById('token-dialog');
      if (tokenDlg && tokenDlg.open) {
        closeTokenDialog();
        show(t('Credential dialog closed automatically after inactivity.', '长时间未操作，已自动关闭凭据弹窗。'));
      }
      if (batchCreatedRows.length) {
        batchCreatedRows = [];
        const dlBtn = document.getElementById('batch-download-csv');
        if (dlBtn) dlBtn.hidden = true;
        const st = document.getElementById('batch-status');
        if (st) st.textContent = t('One-time batch credentials cleared from memory after inactivity.', '长时间未操作，已自动清除内存中的一次性批量凭据。');
      }
    }, 120000);
  }

  async function load(silent = false) {
    if (sessionExpired) return;
    try {
      const data = await api('/api/clients');
      clients = data.clients || [];
      const validIds = new Set(clients.map(c => c.id));
      for (const id of [...selectedClients]) {
        if (!validIds.has(id)) selectedClients.delete(id);
      }
      await loadGateway();
      render();
    } catch (e) {
      if (e.status === 401) return;
      if (!silent) throw e;
      show(t('Automatic refresh failed', '自动刷新失败'));
    }
  }

  function renderRouting(g) {
    const el = document.getElementById('routing-status');
    const routes = (g && g.routes) || [];
    const domains = (g && g.dns_domains) || [];
    const ipv6 = g && g.ipv6_pool;
    const direct = g && g.peer_to_peer;
    const safeDns = Boolean(g && g.dns_resolver && ((g.dns_blocklist_domains || 0) > 0 || (g.dns_blocked_total || 0) > 0));
    el.hidden = !routes.length && !ipv6 && !direct && !safeDns;
    if (el.hidden) return;
    el.innerHTML =
      '<span class="gateway-dot"></span><div>' +
      (routes.length
        ? '<div><strong>' + esc(t('Split tunnel', '分流隧道')) + '</strong> · ' +
          esc(t('clients route only', '仅路由')) + ' <code>' + routes.map(esc).join('</code>, <code>') + '</code>' +
          (domains.length ? ' · DNS: ' + domains.map(d => '<code>' + esc(d) + '</code>').join(', ') : '') + '</div>'
        : '<div><strong>' + esc(t('Full tunnel', '全局隧道')) + '</strong> · ' +
          esc(t('clients route all traffic through this gateway', '所有客户端流量经由此网关转发')) + '</div>') +
      (ipv6
        ? '<div><strong>' + esc(t('Dual stack', '双栈 IPv6')) + '</strong> · <code>' + esc(ipv6) + '</code></div>'
        : '') +
      (direct
        ? '<div><strong>' + esc(t('Direct paths', 'P2P 直连')) + '</strong> · ' +
          esc(t('enabled for peer-reachable devices', '已对同组设备开启 UDP 直连')) + '</div>'
        : '') +
      (safeDns
        ? '<div><strong>' + esc(t('Safe-DNS filter', 'Safe-DNS 过滤')) + '</strong> · ' +
          esc(String(g.dns_blocklist_domains || 0)) + ' ' + esc(t('domain rules', '条规则')) + ' · ' +
          esc(String(g.dns_blocked_total || 0)) + ' ' + esc(t('queries blocked', '次拦截')) + '</div>'
        : '') +
      '</div>';
  }

  function renderFederation(g) {
    const el = document.getElementById('federation-status');
    const fleetEl = document.getElementById('fleet-overview');
    const f = g && g.federation;
    el.hidden = !f;
    syncReadOnlyControls();
    if (!f) {
      if (fleetEl) fleetEl.hidden = true;
      return;
    }
    if (f.role === 'primary') {
      el.classList.remove('down');
      el.innerHTML =
        '<span class="gateway-dot"></span><div><strong>' + esc(t('Primary gateway', '主控网关')) +
        '</strong>' + (g.version ? ' · <code>v' + esc(g.version) + '</code>' : '') + ' · ' +
        esc(t('replicas mirror these accounts for multi-region failover', '副本节点自动同步账号数据，实现全球多节点容灾')) + '</div>';
      renderFleetReplicas(g);
      return;
    }
    if (fleetEl) fleetEl.hidden = true;
    el.classList.toggle('down', !f.connected);
    const primaryUrl = typeof f.primary === 'string' && f.primary.startsWith('https://')
      ? f.primary.replace(/\/+$/, '') + '/portal/admin'
      : '';
    el.innerHTML =
      '<span class="gateway-dot"></span><div class="banner-body"><div><strong>' +
      esc(f.connected ? t('Replica node (read-only)', '副本节点（只读镜像）') : t('Primary unreachable', '主节点不可达')) +
      '</strong> · ' + esc(t('syncing from', '同步源')) + ' <code>' + esc(f.primary) + '</code>' +
      (f.last_sync ? ' · ' + esc(t('last synced', '最近同步')) + ' ' + esc(relative(f.last_sync)) : '') +
      '<div class="submetric">' + esc(t('Client changes are disabled on replicas. Manage accounts on the primary gateway.', '副本节点已锁定只读，请在主节点管理账号。')) +
      (f.error ? ' ' + esc(t('Last error:', '最近错误：')) + ' ' + esc(f.error) : '') + '</div></div>' +
      (primaryUrl ? '<a class="secondary banner-cta" href="' + esc(primaryUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(t('Open Primary Console ↗', '前往主节点管理 ↗')) + '</a>' : '') +
      '</div>';
  }

  function renderFleetReplicas(g) {
    const el = document.getElementById('fleet-overview');
    if (!el) return;
    const replicas = Array.isArray(g && g.replicas) ? g.replicas : [];
    const hasBudget = Boolean(g && (g.monthly_transfer_bytes != null || g.max_monthly_bytes));
    if (!replicas.length && !hasBudget) {
      el.hidden = true;
      return;
    }
    el.hidden = false;
    const localCard =
      '<article class="fleet-card">' +
      '<div class="fleet-head"><strong>' + esc(t('This primary node', '当前主节点')) + '</strong><span class="fleet-badge ok">' + esc(t('Online', '在线')) + '</span></div>' +
      '<div class="fleet-meta">' +
      (g.version ? '<span>v' + esc(g.version) + '</span>' : '') +
      (g.monthly_transfer_bytes != null
        ? '<span>' + esc(t('Month:', '本月：')) + ' ' + esc(bytes(g.monthly_transfer_bytes)) +
          (g.max_monthly_bytes ? ' / ' + esc(bytes(g.max_monthly_bytes)) : '') + '</span>'
        : '') +
      (g.dns_resolver ? '<span>Safe-DNS: ' + esc(String(g.dns_blocked_total || 0)) + '</span>' : '') +
      '</div></article>';
    const replicaCards = replicas.map(r => {
      const host = String(r.origin || '').replace(/^https?:\/\//, '');
      const ok = Boolean(r.healthy && !r.stale);
      const badgeCls = ok ? 'ok' : 'warn';
      const badgeTxt = r.stale ? t('Stale', '同步超时') : (r.healthy ? t('Synced', '已同步') : t('Degraded', '异常'));
      const cap = r.max_tunnels ? r.active_tunnels + ' / ' + r.max_tunnels : String(r.active_tunnels || 0);
      const age = r.age_secs < 60 ? r.age_secs + 's' : Math.floor(r.age_secs / 60) + 'm';
      return '<article class="fleet-card">' +
        '<div class="fleet-head"><strong class="mono">' + esc(host) + '</strong><span class="fleet-badge ' + badgeCls + '">' + esc(badgeTxt) + '</span></div>' +
        '<div class="fleet-meta">' +
        '<span>' + esc(t('Tunnels:', '隧道：')) + ' ' + esc(cap) + '</span>' +
        '<span>' + esc(t('Month:', '本月：')) + ' ' + esc(bytes(r.monthly_bytes || 0)) + (r.max_monthly_bytes ? ' / ' + esc(bytes(r.max_monthly_bytes)) : '') + '</span>' +
        '<span>' + esc(t('Heartbeat:', '心跳：')) + ' ' + esc(age) + '</span>' +
        '</div></article>';
    }).join('');
    el.innerHTML =
      '<div class="fleet-title">' + esc(t('Fleet & Federation Health', '全球节点与联邦健康状态')) + '</div>' +
      '<div class="fleet-grid">' + localCard + replicaCards + '</div>';
  }

  function syncReadOnlyControls() {
    const ro = isReadOnly();
    const createBtn = document.getElementById('new-client-btn');
    const batchBtn = document.getElementById('batch-create-btn');
    if (createBtn) createBtn.hidden = ro;
    if (batchBtn) batchBtn.hidden = ro;
    if (ro && selectedClients.size) {
      selectedClients.clear();
      renderBulkBar();
    }
  }

  async function loadGateway() {
    const g = await api('/api/gateway').catch(() => undefined);
    // Preserve last known gatewayInfo on transient network/API errors so a
    // replica never flips back to writable mid-session.
    if (g === undefined) return;
    gatewayLoaded = true;
    gatewayInfo = g;
    const el = document.getElementById('gateway-status');
    renderRouting(g);
    renderFederation(g);
    const ups = (g && (g.upstreams || (g.upstream ? [g.upstream] : []))) || [];
    if (!ups.length) {
      el.hidden = true;
      return;
    }
    const down = ups.some(u => !u.connected);
    el.hidden = false;
    el.classList.toggle('down', down);
    el.innerHTML =
      '<span class="gateway-dot"></span><div>' +
      ups.map(u =>
        '<div><strong>' +
        (u.name
          ? esc(t('Exit ', '出口 ')) + esc(u.name)
          : esc(u.connected ? t('Relaying through next hop', '经由下一跳中继') : t('Next hop unavailable', '下一跳不可用'))) +
        '</strong>' +
        (u.name ? ' · ' + esc(u.connected ? t('connected', '已连接') : t('unavailable', '不可用')) : '') +
        ' · <code>' + esc(u.url) + '</code>' +
        (u.connected ? ' · ' + esc(u.address || '') + ' (' + esc((u.transport || '').toUpperCase()) + ')' : '') +
        (!u.connected ? '<div class="submetric">' + esc(u.error || t('Connecting…', '连接中…')) + '</div>' : '') +
        '</div>'
      ).join('') +
      '</div>';
  }

  const initials = name => name.split(/\s+/).filter(Boolean).slice(0, 2).map(x => x[0]).join('').toUpperCase() || '?';
  const relative = value => {
    const seconds = Math.max(0, (Date.now() - new Date(value)) / 1000);
    if (seconds < 60) return t('just now', '刚刚');
    if (seconds < 3600) return Math.floor(seconds / 60) + t('m ago', ' 分钟前');
    if (seconds < 86400) return Math.floor(seconds / 3600) + t('h ago', ' 小时前');
    return Math.floor(seconds / 86400) + t('d ago', ' 天前');
  };
  const bytes = value => {
    let n = Number(value) || 0;
    let i = 0;
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (n >= 10 || i === 0 ? Math.round(n) : n.toFixed(1)) + ' ' + u[i];
  };
  const time = value => (value ? relative(value) : t('Never', '从未'));
  const activity = c => Math.max(
    Date.parse(c.last_connected || 0),
    Date.parse(c.last_disconnected || 0),
    ...(c.devices || []).map(d => Date.parse(d.last_seen || 0))
  );
  const pad = n => String(n).padStart(2, '0');
  const dateInput = value => {
    if (!value) return '';
    const d = new Date(value);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
  };
  const daysLeft = c => (c.expires_at ? Math.ceil((Date.parse(c.expires_at) - Date.now()) / 86400000) : Infinity);
  const prefixList = v => v.split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
  const ruleList = v => v.split(/[,;\n]+/).map(x => x.trim().replace(/\s+/g, ' ')).filter(Boolean);

  function accessFromForm() {
    const exit = document.getElementById('access-exit').value;
    return {
      allow: ruleList(document.getElementById('access-allow').value),
      deny: ruleList(document.getElementById('access-deny').value),
      group: document.getElementById('access-group').value.trim() || null,
      exit: exit || null,
    };
  }

  function fillAccess(a) {
    a = a || {};
    document.getElementById('access-allow').value = (a.allow || []).join(', ');
    document.getElementById('access-deny').value = (a.deny || []).join(', ');
    document.getElementById('access-group').value = a.group || '';
    const exits = [...((gatewayInfo && gatewayInfo.exits) || [])];
    if (a.exit && !exits.includes(a.exit)) exits.push(a.exit);
    const select = document.getElementById('access-exit');
    select.innerHTML = '<option value="">' + esc(t('Gateway default', '网关默认出口')) + '</option>' +
      exits.map(x => '<option value="' + esc(x) + '">' + esc(x) + '</option>').join('');
    select.value = a.exit || '';
    document.getElementById('access-exit-field').hidden = !exits.length;
    document.getElementById('access-section').open = Boolean(a.allow?.length || a.deny?.length || a.group || a.exit);
  }

  const sameAccess = (a, b) =>
    JSON.stringify({ allow: a.allow || [], deny: a.deny || [], group: a.group || null, exit: a.exit || null }) ===
    JSON.stringify({ allow: b.allow || [], deny: b.deny || [], group: b.group || null, exit: b.exit || null });

  function accessSummary(a) {
    if (!a) return '';
    const parts = [];
    if (a.group) parts.push(t('Group ', '分组 ') + esc(a.group));
    if (a.allow?.length) parts.push(t('Allows ', '允许 ') + a.allow.map(esc).join(', '));
    if (a.deny?.length) parts.push(t('Blocks ', '拦截 ') + a.deny.map(esc).join(', '));
    if (a.exit) parts.push(t('Exit ', '出口 ') + esc(a.exit));
    return parts.join(' · ');
  }

  function editSubnets(client, device) {
    const c = clients.find(x => x.id === client);
    const d = c?.devices.find(x => x.id === device);
    if (!d) return;
    document.getElementById('subnets-client').value = client;
    document.getElementById('subnets-device').value = device;
    document.getElementById('subnets-title').textContent = t('Routed subnets · ', '设备路由子网 · ') + (d.name || d.id);
    document.getElementById('subnets-input').value = (d.subnets || []).join(', ');
    openModal('subnets-dialog', 'subnets-input');
  }

  function closeSubnetsDialog() {
    document.getElementById('subnets-dialog').close();
    syncModalScroll();
  }

  async function saveSubnets(e) {
    e.preventDefault();
    const client = document.getElementById('subnets-client').value;
    const device = document.getElementById('subnets-device').value;
    const value = document.getElementById('subnets-input').value;
    if (!client || !device) return;
    try {
      await api('/api/clients/' + client + '/devices/' + encodeURIComponent(device) + '/subnets', {
        method: 'PUT',
        body: JSON.stringify({ subnets: prefixList(value) }),
      });
      closeSubnetsDialog();
      show(t('Subnet routes updated', '子网路由已更新'));
      await load();
    } catch (err) {
      show(err.message);
    }
  }

  function syncConfirmButton() {
    const ok = !confirmRequiredMatch || document.getElementById('confirm-match-input').value === confirmRequiredMatch;
    document.getElementById('confirm-submit').disabled = !ok;
  }

  function finishConfirmDialog(result) {
    const resolve = confirmResolver;
    confirmResolver = null;
    confirmRequiredMatch = '';
    const dlg = document.getElementById('confirm-dialog');
    if (dlg.open) dlg.close();
    syncModalScroll();
    if (resolve) resolve(result);
  }

  function askConfirm({
    title = t('Confirm action', '确认操作'),
    message = '',
    confirmLabel = t('Confirm', '确认'),
    danger = true,
    requireMatch = '',
    matchLabel = '',
  }) {
    if (confirmResolver) finishConfirmDialog(false);
    return new Promise(resolve => {
      confirmResolver = resolve;
      confirmRequiredMatch = requireMatch || '';
      document.getElementById('confirm-title').textContent = title;
      document.getElementById('confirm-message').textContent = message;
      const field = document.getElementById('confirm-match-field');
      const input = document.getElementById('confirm-match-input');
      const label = document.getElementById('confirm-match-label');
      field.hidden = !confirmRequiredMatch;
      input.value = '';
      input.placeholder = confirmRequiredMatch;
      label.textContent = matchLabel || (confirmRequiredMatch
        ? t('Type "' + confirmRequiredMatch + '" to confirm', '输入「' + confirmRequiredMatch + '」以确认')
        : t('Confirmation', '确认'));
      const btn = document.getElementById('confirm-submit');
      btn.textContent = confirmLabel;
      btn.className = danger ? 'danger' : 'primary';
      syncConfirmButton();
      const dlg = document.getElementById('confirm-dialog');
      if (!dlg.open) dlg.showModal();
      syncModalScroll();
      (confirmRequiredMatch ? input : btn).focus({ preventScroll: true });
    });
  }

  function limitsFormRaw() {
    return {
      expires: document.getElementById('expires-on').value,
      quota: document.getElementById('quota-gb').value,
      rate: document.getElementById('rate-mbps').value,
    };
  }

  function limitsFormChanged() {
    const cur = limitsFormRaw();
    return !initialLimitsForm ||
      cur.expires !== initialLimitsForm.expires ||
      cur.quota !== initialLimitsForm.quota ||
      cur.rate !== initialLimitsForm.rate;
  }

  function limitsFromForm(prev) {
    const cur = limitsFormRaw();
    const keep = Boolean(prev && initialLimitsForm);
    return {
      expires_at: keep && cur.expires === initialLimitsForm.expires
        ? prev.expires_at
        : (cur.expires ? new Date(cur.expires + 'T23:59:59').toISOString() : null),
      monthly_quota_bytes: keep && cur.quota === initialLimitsForm.quota
        ? prev.monthly_quota_bytes
        : (cur.quota ? Math.round(Number(cur.quota) * 1073741824) : null),
      rate_limit_kbps: keep && cur.rate === initialLimitsForm.rate
        ? prev.rate_limit_kbps
        : (cur.rate ? Math.round(Number(cur.rate) * 1000) : null),
    };
  }

  function statusLabel(c) {
    if (!c.enabled) return ['off', t('Disabled', '已禁用')];
    if (c.status === 'expired') return ['off', t('Expired', '已过期')];
    if (c.status === 'quota_exceeded') return ['off', t('Over quota', '超配额')];
    return [c.active_sessions ? 'live' : '', c.active_sessions ? t('Online', '在线') : t('Enabled', '已启用')];
  }

  const needsAttention = c =>
    !c.enabled ||
    c.status !== 'active' ||
    c.pending_devices > 0 ||
    daysLeft(c) <= 7 ||
    c.device_count >= c.max_devices ||
    !c.last_connected ||
    (Date.now() - activity(c) > 30 * 86400000);

  function hardwareLabel(h) {
    return (h.platform === 'tpm' ? 'TPM' : h.level === 'strongbox' ? 'Android StrongBox' : 'Android TEE') +
      (h.vendor ? ' · ' + h.vendor : '');
  }

  function renderPendingApprovalsBar() {
    const bar = document.getElementById('pending-approvals-bar');
    if (!bar) return;
    const ro = isReadOnly();
    const pending = [];
    for (const c of clients) {
      for (const d of (c.devices || [])) {
        if (d.status === 'pending') pending.push({ client: c, device: d });
      }
    }
    if (!pending.length || ro) {
      bar.hidden = true;
      bar.innerHTML = '';
      return;
    }
    bar.hidden = false;
    bar.innerHTML =
      '<div class="pending-head"><strong>' +
      esc(t(pending.length + ' device(s) awaiting approval', pending.length + ' 台设备等待审批入网')) +
      '</strong></div><div class="pending-list">' +
      pending.map(({ client, device }) =>
        '<div class="pending-item"><div><strong>' + esc(device.name || device.id) + '</strong> ' +
        '<span class="submetric inline">(' + esc(client.name) + ' · ' + esc(device.id.slice(0, 12)) + ')</span></div>' +
        '<div class="pending-actions">' +
        '<button type="button" class="primary sm" data-pending-action="approve" data-client="' + esc(client.id) + '" data-device="' + esc(device.id) + '">' + esc(t('Approve', '批准')) + '</button>' +
        '<button type="button" class="danger sm" data-pending-action="deny" data-client="' + esc(client.id) + '" data-device="' + esc(device.id) + '">' + esc(t('Deny', '拒绝')) + '</button>' +
        '</div></div>'
      ).join('') + '</div>';
  }

  function renderBulkBar() {
    const bar = document.getElementById('bulk-bar');
    if (!bar) return;
    const count = selectedClients.size;
    if (!count || isReadOnly()) {
      bar.hidden = true;
      return;
    }
    bar.hidden = false;
    const label = document.getElementById('bulk-count');
    if (label) label.textContent = t(count + ' selected', '已选 ' + count + ' 个客户端');
    bar.querySelectorAll('button[data-bulk-action]').forEach(btn => {
      btn.disabled = bulkInFlight;
    });
  }

  function syncSelectAllCheckbox() {
    const master = document.getElementById('select-all-clients');
    if (!master) return;
    const visible = getFilteredClients();
    const count = visible.filter(c => selectedClients.has(c.id)).length;
    master.checked = visible.length > 0 && count === visible.length;
    master.indeterminate = count > 0 && count < visible.length;
  }

  function quotaProgressHtml(c) {
    if (!c.monthly_quota_bytes) return '';
    const used = c.quota_used_bytes || 0;
    const pct = Math.min(100, Math.round((used * 100) / c.monthly_quota_bytes));
    const cls = pct >= 100 ? 'danger' : pct >= 80 ? 'warn' : '';
    return '<div class="quota-mini" title="' + esc(bytes(used) + ' / ' + bytes(c.monthly_quota_bytes) + ' (' + pct + '%)') + '">' +
      '<span class="quota-mini-fill ' + cls + '" style="width:' + pct + '%"></span></div>' +
      '<span class="submetric">' + esc(bytes(used)) + ' / ' + esc(bytes(c.monthly_quota_bytes)) + ' (' + pct + '%)</span>';
  }

  function deviceRows(c) {
    if (!c.devices.length) return '<div class="device-panel">' + esc(t('No enrolled devices.', '暂无已注册设备。')) + '</div>';
    const ro = isReadOnly();
    return '<div class="device-panel"><table class="device-table"><thead><tr>' +
      '<th>' + esc(t('Device', '设备')) + '</th>' +
      '<th>' + esc(t('State', '状态')) + '</th>' +
      '<th>' + esc(t('Transport / address', '协议 / 地址')) + '</th>' +
      '<th>' + esc(t('Traffic', '流量')) + '</th>' +
      '<th>' + esc(t('Connections', '连接次数')) + '</th>' +
      '<th>' + esc(t('Last seen', '最近活跃')) + '</th>' +
      '<th></th></tr></thead><tbody>' +
      c.devices.map(d =>
        '<tr><td><strong>' + esc(d.name || d.id) + '</strong>' +
        '<button type="button" class="device-id-copy" data-action="copy-device" data-device="' + esc(d.id) + '" title="' + esc(t('Copy device ID', '复制设备 ID')) + '">' + esc(d.id) + '</button>' +
        '<span class="submetric">' + esc(t('Enrolled ', '注册于 ')) + esc(time(d.first_seen)) + '</span>' +
        (d.hardware ? '<span class="submetric hardware-key">' + esc(t('Hardware key · ', '硬件密钥 · ')) + esc(hardwareLabel(d.hardware)) + '</span>' : '') +
        (gatewayInfo && gatewayInfo.dns_resolver && d.dns_name ? '<span class="submetric"><code>' + esc(d.dns_name) + '</code></span>' : '') +
        '</td><td>' +
        (d.status === 'pending'
          ? '<span class="warning">' + esc(t('Awaiting approval', '待审批')) + '</span>'
          : d.status === 'denied'
            ? '<span class="status off">' + esc(t('Denied', '已拒绝')) + '</span>'
            : d.active_sessions
              ? '<span class="device-online">' + d.active_sessions + ' ' + esc(t('active', '活跃')) + '</span>'
              : esc(t('Idle', '空闲'))) +
        '</td><td>' + esc(d.transport || '—') +
        '<span class="submetric">' + esc(d.assigned_address || d.target || t('No current endpoint', '无当前端点')) + '</span>' +
        (d.subnets?.length ? '<span class="submetric">' + esc(t('Routes ', '子网 ')) + d.subnets.map(esc).join(', ') + '</span>' : '') +
        '</td><td><span class="up">↑ ' + esc(bytes(d.bytes_uploaded)) + '</span><span class="submetric down">↓ ' + esc(bytes(d.bytes_downloaded)) + '</span></td>' +
        '<td>' + d.connections_total + '</td>' +
        '<td>' + esc(time(d.last_seen)) + '<span class="submetric">' + esc(t('Ended ', '断开于 ')) + esc(time(d.last_disconnected)) + '</span></td>' +
        '<td>' + (ro ? '' : '<div class="row-actions">' +
          (d.status && d.status !== 'approved' ? '<button type="button" class="secondary" data-action="approve" data-client="' + esc(c.id) + '" data-device="' + esc(d.id) + '">' + esc(t('Approve', '批准')) + '</button>' : '') +
          (d.status === 'pending' ? '<button type="button" class="secondary" data-action="deny" data-client="' + esc(c.id) + '" data-device="' + esc(d.id) + '">' + esc(t('Deny', '拒绝')) + '</button>' : '') +
          (d.id !== 'forward-proxy' ? '<button type="button" class="secondary" data-action="subnets" data-client="' + esc(c.id) + '" data-device="' + esc(d.id) + '">' + esc(t('Subnets', '子网')) + '</button>' : '') +
          '<button type="button" class="danger" data-action="device" data-client="' + esc(c.id) + '" data-device="' + esc(d.id) + '">' + esc(t('Forget', '移除')) + '</button></div>') +
        '</td></tr>'
      ).join('') + '</tbody></table></div>';
  }

  function getFilteredClients() {
    const q = document.getElementById('search')?.value.trim().toLowerCase() || '';
    const sort = document.getElementById('sort')?.value || 'activity';
    return clients
      .filter(c =>
        (filter === 'all' ||
          (filter === 'active' && c.active_sessions > 0) ||
          (filter === 'attention' && needsAttention(c)) ||
          (filter === 'disabled' && !c.enabled)) &&
        (!q ||
          c.name.toLowerCase().includes(q) ||
          c.id.toLowerCase().includes(q) ||
          (c.devices || []).some(d => d.id.toLowerCase().includes(q) || (d.name || '').toLowerCase().includes(q)))
      )
      .sort((a, b) =>
        sort === 'name'
          ? a.name.localeCompare(b.name)
          : sort === 'traffic'
            ? (b.bytes_uploaded + b.bytes_downloaded) - (a.bytes_uploaded + a.bytes_downloaded)
            : sort === 'sessions'
              ? b.active_sessions - a.active_sessions
              : sort === 'capacity'
                ? (b.device_count / Math.max(1, b.max_devices)) - (a.device_count / Math.max(1, a.max_devices))
                : activity(b) - activity(a)
      );
  }

  function render() {
    const sessions = clients.reduce((n, c) => n + c.active_sessions, 0);
    const traffic = clients.reduce((n, c) => n + c.bytes_uploaded + c.bytes_downloaded, 0);
    const attentionCount = clients.filter(needsAttention).length;
    const ro = isReadOnly();

    document.getElementById('client-count').textContent = String(clients.length);
    document.getElementById('session-count').textContent = String(sessions);
    document.getElementById('device-count').textContent = String(clients.reduce((n, c) => n + c.device_count, 0));
    document.getElementById('traffic-total').textContent = bytes(traffic);

    const attnBadge = document.getElementById('attention-badge');
    if (attnBadge) {
      attnBadge.textContent = String(attentionCount);
      attnBadge.hidden = attentionCount === 0;
    }

    renderPendingApprovalsBar();
    renderBulkBar();

    const visible = getFilteredClients();
    document.getElementById('section-count').textContent = t(visible.length + ' of ' + clients.length, '显示 ' + visible.length + ' / ' + clients.length);

    const root = document.getElementById('clients');
    if (!visible.length) {
      root.innerHTML =
        '<div class="empty"><span class="empty-icon">◇</span><strong>' +
        esc(t('No clients found', '没有匹配的客户端')) + '</strong><p>' +
        esc(clients.length ? t('Try another search or filter.', '请尝试其他搜索关键词或筛选条件。') : t('Create your first client to issue secure access.', '创建第一个客户端以签发访问凭据。')) +
        '</p></div>';
      return;
    }

    const allVisibleSelected = visible.length > 0 && visible.every(c => selectedClients.has(c.id));
    root.innerHTML =
      '<div class="table-wrap"><table class="client-table"><thead><tr>' +
      (ro ? '' : '<th class="col-check"><input id="select-all-clients" type="checkbox" aria-label="Select all"' + (allVisibleSelected ? ' checked' : '') + '></th>') +
      '<th>' + esc(t('Client', '客户端')) + '</th>' +
      '<th>' + esc(t('Status', '状态')) + '</th>' +
      '<th>' + esc(t('Sessions', '在线会话')) + '</th>' +
      '<th>' + esc(t('Devices', '设备数')) + '</th>' +
      '<th>' + esc(t('Traffic & Quota', '流量与配额')) + '</th>' +
      '<th>' + esc(t('Last activity', '最近活跃')) + '</th>' +
      '<th></th></tr></thead><tbody>' +
      visible.map(c => {
        const open = expanded.has(c.id);
        const full = c.device_count >= c.max_devices;
        const stale = c.last_connected && Date.now() - activity(c) > 30 * 86400000;
        const checked = selectedClients.has(c.id);
        const menuOpen = openOverflowId === c.id;
        return '<tr class="client-row' + (checked ? ' selected' : '') + '">' +
          (ro ? '' : '<td class="col-check"><input type="checkbox" data-select-client="' + esc(c.id) + '" aria-label="Select ' + esc(c.name) + '"' + (checked ? ' checked' : '') + '></td>') +
          '<td><div class="client-cell"><button type="button" class="expand ' + (open ? 'open' : '') + '" aria-label="Show devices" data-action="expand" data-client="' + esc(c.id) + '">›</button>' +
          '<span class="client-avatar">' + esc(initials(c.name)) + '</span><div><div class="client-name">' + esc(c.name) + '</div><div class="client-id">' + esc(c.id) + '</div></div></div></td>' +
          '<td><span class="status ' + statusLabel(c)[0] + '">' + esc(statusLabel(c)[1]) + '</span>' +
          (c.status === 'active' && daysLeft(c) <= 7 ? '<span class="warning">' + esc(t('Expires in ' + Math.max(daysLeft(c), 0) + 'd', Math.max(daysLeft(c), 0) + ' 天后过期')) + '</span>' : '') +
          (c.pending_devices ? '<span class="warning">' + esc(t(c.pending_devices + ' pending', c.pending_devices + ' 待审批')) + '</span>' : '') +
          (c.rate_limit_kbps ? '<span class="submetric">≤ ' + (c.rate_limit_kbps / 1000) + ' Mbit/s</span>' : '') +
          (accessSummary(c.access) ? '<span class="submetric">' + accessSummary(c.access) + '</span>' : '') +
          (stale ? '<span class="warning">' + esc(t('Stale', '长期未用')) + '</span>' : '') +
          (!c.last_connected ? '<span class="warning">' + esc(t('Unused', '未使用')) + '</span>' : '') +
          '</td><td><span class="metric">' + c.active_sessions + '</span><span class="submetric">' + c.connections_total + ' ' + esc(t('total', '次连接')) + '</span></td>' +
          '<td><span class="metric">' + c.device_count + ' / ' + c.max_devices + '</span>' + (full ? '<span class="warning">' + esc(t('Full', '已满')) + '</span>' : '') + '</td>' +
          '<td class="traffic"><span class="up">↑ ' + esc(bytes(c.bytes_uploaded)) + '</span><span class="submetric down">↓ ' + esc(bytes(c.bytes_downloaded)) + '</span>' + quotaProgressHtml(c) + '</td>' +
          '<td class="last">' + esc(time(c.last_connected)) + '<span class="submetric">' + esc(c.last_disconnected ? t('Ended ', '断开于 ') + time(c.last_disconnected) : t('No completed sessions', '暂无记录')) + '</span></td>' +
          '<td>' + (ro ? '' :
            '<div class="row-actions">' +
            '<button type="button" class="secondary" data-action="access" data-client="' + esc(c.id) + '">' + esc(t('Access', '分享')) + '</button>' +
            '<button type="button" class="secondary" data-action="edit" data-client="' + esc(c.id) + '">' + esc(t('Edit', '编辑')) + '</button>' +
            '<div class="overflow-wrap">' +
            '<button type="button" class="secondary overflow-trigger" aria-haspopup="menu" aria-expanded="' + String(menuOpen) + '" data-action="overflow" data-client="' + esc(c.id) + '" title="' + esc(t('More actions', '更多操作')) + '">⋯</button>' +
            '<div class="overflow-menu"' + (menuOpen ? '' : ' hidden') + ' role="menu">' +
            '<button type="button" role="menuitem" data-action="rotate" data-client="' + esc(c.id) + '">' + esc(t('Rotate token', '轮换令牌')) + '</button>' +
            '<button type="button" role="menuitem" data-action="toggle" data-client="' + esc(c.id) + '">' + esc(c.enabled ? t('Disable client', '禁用客户端') : t('Enable client', '启用客户端')) + '</button>' +
            '<button type="button" role="menuitem" class="danger-item" data-action="delete" data-client="' + esc(c.id) + '">' + esc(t('Delete client', '删除客户端')) + '</button>' +
            '</div></div></div>') +
          '</td></tr>' +
          (open ? '<tr class="device-row"><td colspan="' + (ro ? '7' : '8') + '">' + deviceRows(c) + '</td></tr>' : '');
      }).join('') +
      '</tbody></table></div>';
  }

  function clearModalError(dialog) {
    if (!dialog) return;
    const el = dialog.querySelector('.modal-error');
    if (el) { el.textContent = ''; el.hidden = true; }
  }

  function showModalError(dialog, message) {
    if (!dialog) return false;
    const modal = dialog.querySelector('.modal');
    if (!modal) return false;
    let el = modal.querySelector('.modal-error');
    if (!el) {
      el = document.createElement('div');
      el.className = 'modal-error';
      el.setAttribute('role', 'alert');
      const actions = modal.querySelector('.modal-actions,.access-actions');
      if (actions) modal.insertBefore(el, actions);
      else modal.appendChild(el);
    }
    el.textContent = message;
    el.hidden = false;
    return true;
  }

  function syncModalScroll() {
    const open = ALL_DIALOGS.some(id => document.getElementById(id)?.open);
    if (open && modalScroll === null) {
      modalScroll = { y: window.scrollY, top: document.body.style.top };
      document.body.style.top = '-' + modalScroll.y + 'px';
      document.body.classList.add('modal-open');
    } else if (!open && modalScroll !== null) {
      const saved = modalScroll;
      modalScroll = null;
      document.body.classList.remove('modal-open');
      document.body.style.top = saved.top;
      window.scrollTo(0, saved.y);
    }
  }

  function csvCell(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function csvRawCell(v) {
    return '"' + String(v ?? '').replace(/"/g, '""') + '"';
  }

  function downloadCsv(filename, headers, rows, rawCols = []) {
    const rawSet = new Set(rawCols);
    const lines = [
      headers.map(csvCell).join(','),
      ...rows.map(r => r.map((cell, idx) => (rawSet.has(idx) ? csvRawCell(cell) : csvCell(cell))).join(',')),
    ];
    const blob = new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportClientsCsv(subset = null) {
    const list = subset || clients;
    if (!list.length) {
      show(t('No clients to export', '没有可导出的客户端'));
      return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    const rows = list.map(c => [
      c.name,
      c.enabled ? (c.status || 'active') : 'disabled',
      c.active_sessions || 0,
      c.device_count || 0,
      c.max_devices || 0,
      (c.bytes_uploaded || 0) + (c.bytes_downloaded || 0),
      c.monthly_quota_bytes || '',
      c.expires_at || '',
    ]);
    downloadCsv(
      'porta-clients-' + stamp + '.csv',
      ['name', 'status', 'active_sessions', 'devices', 'max_devices', 'total_bytes', 'monthly_quota_bytes', 'expires_at'],
      rows
    );
    show(t('Exported ' + rows.length + ' clients to CSV', '已导出 ' + rows.length + ' 条客户端记录'));
  }

  async function runBulkAction(action) {
    const ids = [...selectedClients];
    if (!ids.length || isReadOnly() || bulkInFlight) return;
    if (action === 'export') {
      exportClientsCsv(clients.filter(c => selectedClients.has(c.id)));
      return;
    }
    const labels = {
      enable: [t('Enable selected clients', '批量启用客户端'), t('Enable ' + ids.length + ' selected client(s)?', '确定启用已选的 ' + ids.length + ' 个客户端？'), false],
      disable: [t('Disable selected clients', '批量禁用客户端'), t('Disable ' + ids.length + ' selected client(s)? Their active sessions will disconnect.', '确定禁用已选的 ' + ids.length + ' 个客户端？当前活跃连接将立即断开。'), true],
      'reset-quota': [t('Reset monthly quota', '批量重置本月配额'), t('Clear monthly quota usage for ' + ids.length + ' selected client(s)?', '确定清空已选 ' + ids.length + ' 个客户端的本月流量计数？'), false],
      'extend-30d': [t('Extend expiry by 30 days', '批量延期 30 天'), t('Extend expiration by 30 days from today (or current expiry if later) for ' + ids.length + ' selected client(s)?', '为已选 ' + ids.length + ' 个客户端延长 30 天有效期（在当前有效期与今天较晚者基础上加 30 天）？'), false],
    };
    const [title, message, danger] = labels[action] || [];
    if (!title) return;
    if (!await askConfirm({ title, message, confirmLabel: title, danger })) return;
    bulkInFlight = true;
    renderBulkBar();
    let ok = 0;
    let fail = 0;
    try {
      for (const id of ids) {
        if (sessionExpired) break;
        const c = clients.find(x => x.id === id);
        if (!c) continue;
        try {
          if (action === 'enable' || action === 'disable') {
            await api('/api/clients/' + id, {
              method: 'PUT',
              body: JSON.stringify({ name: c.name, max_devices: c.max_devices, enabled: action === 'enable' }),
            });
          } else if (action === 'reset-quota') {
            await api('/api/clients/' + id + '/usage/reset', { method: 'POST' });
          } else if (action === 'extend-30d') {
            const baseMs = Math.max(Date.now(), c.expires_at ? Date.parse(c.expires_at) : 0);
            const nextIso = new Date(baseMs + 30 * 86400000).toISOString();
            await api('/api/clients/' + id + '/limits', {
              method: 'PUT',
              body: JSON.stringify({
                expires_at: nextIso,
                monthly_quota_bytes: c.monthly_quota_bytes ?? null,
                rate_limit_kbps: c.rate_limit_kbps ?? null,
              }),
            });
          }
          selectedClients.delete(id);
          ok++;
        } catch (err) {
          if (err && err.status === 401) break;
          fail++;
        }
      }
    } finally {
      bulkInFlight = false;
      renderBulkBar();
    }
    if (!sessionExpired) {
      await load(true).catch(() => {});
      show(t('Updated ' + ok + ' client(s)' + (fail ? ' (' + fail + ' failed)' : ''), '已完成 ' + ok + ' 个客户端' + (fail ? '（' + fail + ' 个失败）' : '')));
    }
  }

  function openBatchCreate() {
    if (isReadOnly()) return;
    batchCreatedRows = [];
    document.getElementById('batch-names').value = '';
    document.getElementById('batch-prefix').value = '';
    document.getElementById('batch-count').value = '5';
    document.getElementById('batch-devices').value = '5';
    document.getElementById('batch-quota').value = '';
    document.getElementById('batch-expires').value = '';
    document.getElementById('batch-status').textContent = '';
    document.getElementById('batch-download-csv').hidden = true;
    document.getElementById('batch-submit').disabled = false;
    openModal('batch-dialog', 'batch-names');
  }

  function closeBatchDialog() {
    batchCreatedRows = [];
    document.getElementById('batch-dialog').close();
    syncModalScroll();
  }

  function downloadBatchCsv() {
    if (!batchCreatedRows.length) return;
    const stamp = new Date().toISOString().slice(0, 10);
    downloadCsv('porta-batch-credentials-' + stamp + '.csv', ['name', 'token', 'access_link'], batchCreatedRows, [1, 2]);
  }

  async function runBatchCreate(e) {
    e.preventDefault();
    if (isReadOnly()) return;
    const statusEl = document.getElementById('batch-status');
    const submitBtn = document.getElementById('batch-submit');
    const dlBtn = document.getElementById('batch-download-csv');
    const rawLines = document.getElementById('batch-names').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const prefix = document.getElementById('batch-prefix').value.trim();
    const count = Math.min(50, Math.max(1, Number(document.getElementById('batch-count').value) || 1));
    const names = rawLines.length
      ? rawLines.slice(0, 50)
      : (prefix ? Array.from({ length: count }, (_, i) => prefix + '-' + String(i + 1).padStart(2, '0')) : []);
    if (!names.length) {
      statusEl.textContent = t('Enter at least one client name or a name prefix.', '请输入至少一个客户端名称或名称前缀。');
      return;
    }
    const max_devices = Math.min(100, Math.max(1, Number(document.getElementById('batch-devices').value) || 5));
    const quotaGb = Number(document.getElementById('batch-quota').value);
    const expiresRaw = document.getElementById('batch-expires').value;
    const limits = {
      expires_at: expiresRaw ? new Date(expiresRaw + 'T23:59:59').toISOString() : null,
      monthly_quota_bytes: quotaGb > 0 ? Math.round(quotaGb * 1073741824) : null,
      rate_limit_kbps: null,
    };
    const hasLimits = Boolean(limits.expires_at || limits.monthly_quota_bytes);
    submitBtn.disabled = true;
    dlBtn.hidden = true;
    batchCreatedRows = [];
    let failed = 0;
    for (let i = 0; i < names.length; i++) {
      if (sessionExpired) break;
      const name = names[i];
      statusEl.textContent = t('Creating ' + (i + 1) + ' of ' + names.length + ' (' + name + ')…', '正在创建第 ' + (i + 1) + ' / ' + names.length + ' 个（' + name + '）…');
      let created = null;
      try {
        created = await api('/api/clients', { method: 'POST', body: JSON.stringify({ name, max_devices }) });
        if (hasLimits) {
          await api('/api/clients/' + created.client.id + '/limits', { method: 'PUT', body: JSON.stringify(limits) });
        }
        let link = '';
        if (location.protocol === 'https:') {
          try {
            const acc = await api('/api/client-access', {
              method: 'POST',
              body: JSON.stringify({ origin: location.origin, token: created.token }),
            });
            if (acc && typeof acc.url === 'string') link = acc.url;
          } catch {}
        }
        batchCreatedRows.push([created.client.name, created.token, link]);
      } catch (err) {
        if (created) {
          await api('/api/clients/' + created.client.id, { method: 'DELETE' }).catch(() => {});
        }
        if (err && err.status === 401) break;
        failed++;
      }
    }
    submitBtn.disabled = false;
    dlBtn.hidden = !batchCreatedRows.length;
    if (batchCreatedRows.length) scheduleSecretIdleClear();
    statusEl.textContent = t(
      'Created ' + batchCreatedRows.length + ' client(s)' + (failed ? ' (' + failed + ' failed)' : '') + '. Download CSV now — tokens are shown once.',
      '已创建 ' + batchCreatedRows.length + ' 个客户端' + (failed ? '（' + failed + ' 个失败）' : '') + '。请立即下载 CSV，令牌仅展示一次。'
    );
    if (batchCreatedRows.length) await load(true).catch(() => {});
  }

  function openModal(id, focus) {
    openOverflowId = '';
    for (const other of ALL_DIALOGS) {
      if (other !== id) {
        if (other === 'token-dialog') clearToken();
        const el = document.getElementById(other);
        if (el && el.open) el.close();
      }
    }
    const dialog = document.getElementById(id);
    clearModalError(dialog);
    if (!dialog.open) dialog.showModal();
    syncModalScroll();
    const target = document.getElementById(focus);
    if (target) target.focus({ preventScroll: true });
  }

  function openCreate() {
    if (isReadOnly()) return;
    initialLimitsForm = null;
    document.getElementById('share-client-access').hidden = true;
    document.getElementById('disconnect-client').hidden = true;
    document.getElementById('edit-id').value = '';
    document.getElementById('dialog-title').textContent = t('New client', '新建客户端');
    document.getElementById('client-name').value = '';
    document.getElementById('device-limit').value = '5';
    document.getElementById('expires-on').value = '';
    document.getElementById('quota-gb').value = '';
    document.getElementById('rate-mbps').value = '';
    document.getElementById('reset-usage').hidden = true;
    document.getElementById('enrollment-policy').value = 'open';
    document.getElementById('standard-clients').checked = false;
    document.getElementById('require-hardware').checked = false;
    document.getElementById('open-enrollment').hidden = true;
    document.getElementById('enrollment-window').hidden = true;
    fillAccess(null);
    openModal('client-dialog', 'client-name');
  }

  function openEdit(id) {
    const c = clients.find(x => x.id === id);
    if (!c) return;
    document.getElementById('share-client-access').hidden = false;
    document.getElementById('disconnect-client').hidden = false;
    document.getElementById('edit-id').value = id;
    document.getElementById('dialog-title').textContent = t('Edit client', '编辑客户端');
    document.getElementById('client-name').value = c.name;
    document.getElementById('device-limit').value = c.max_devices;
    document.getElementById('expires-on').value = dateInput(c.expires_at);
    document.getElementById('quota-gb').value = c.monthly_quota_bytes ? +(c.monthly_quota_bytes / 1073741824).toFixed(2) : '';
    document.getElementById('rate-mbps').value = c.rate_limit_kbps ? c.rate_limit_kbps / 1000 : '';
    initialLimitsForm = limitsFormRaw();
    document.getElementById('reset-usage').hidden = !c.monthly_quota_bytes;
    document.getElementById('enrollment-policy').value = c.enrollment || 'open';
    document.getElementById('standard-clients').checked = Boolean(c.standard_clients);
    document.getElementById('require-hardware').checked = Boolean(c.require_hardware);
    document.getElementById('open-enrollment').hidden = (c.enrollment || 'open') === 'open';
    const w = document.getElementById('enrollment-window');
    w.hidden = !c.enrollment_open_until;
    w.textContent = c.enrollment_open_until
      ? t('New devices can enroll directly until ', '新设备可直接注册至 ') + new Date(c.enrollment_open_until).toLocaleTimeString()
      : '';
    fillAccess(c.access);
    openModal('client-dialog', 'save-client');
  }

  async function openEnrollmentWindow(id) {
    if (!id) return;
    try {
      await api('/api/clients/' + id + '/enrollment', {
        method: 'PUT',
        body: JSON.stringify({ policy: document.getElementById('enrollment-policy').value, open_for_minutes: 15 }),
      });
      closeDialog();
      show(t('New devices can enroll for 15 minutes', '已开放 15 分钟免审批入网窗口'));
      await load();
    } catch (e) { show(e.message); }
  }

  async function reviewDevice(client, device, action) {
    if (action === 'deny') {
      const d = clients.find(x => x.id === client)?.devices.find(x => x.id === device);
      if (!await askConfirm({
        title: t('Deny device', '拒绝设备'),
        message: t('Deny "' + (d?.name || device) + '"? It cannot connect until approved or forgotten.', '确定拒绝「' + (d?.name || device) + '」？在批准或移除前该设备将无法连接。'),
        confirmLabel: t('Deny device', '拒绝设备'),
      })) return;
    }
    try {
      await api('/api/clients/' + client + '/devices/' + encodeURIComponent(device) + '/' + action, { method: 'POST' });
      show(action === 'approve' ? t('Device approved', '已批准设备') : t('Device denied', '已拒绝设备'));
      await load();
    } catch (e) { show(e.message); }
  }

  async function resetUsage(id) {
    if (!id) return;
    if (!await askConfirm({
      title: t('Reset monthly quota', '重置本月配额'),
      message: t('Clear monthly usage for this client so blocked devices can connect again?', '清空该客户端本月流量统计并恢复连接权限？'),
      confirmLabel: t('Reset quota', '重置配额'),
      danger: false,
    })) return;
    try {
      await api('/api/clients/' + id + '/usage/reset', { method: 'POST' });
      closeDialog();
      show(t('Quota usage reset', '配额已重置'));
      await load();
    } catch (e) { show(e.message); }
  }

  async function disconnectNow(id) {
    if (!id) return;
    if (!await askConfirm({
      title: t('Disconnect active sessions', '断开活跃连接'),
      message: t('Disconnect all active VPN and proxy sessions now? The token stays valid.', '立即断开该客户端全部在线隧道？令牌保持有效，设备可重新连接。'),
      confirmLabel: t('Disconnect now', '立即断开'),
    })) return;
    try {
      await api('/api/clients/' + id + '/disconnect', { method: 'POST' });
      closeDialog();
      show(t('Active sessions disconnected', '已断开活跃连接'));
      await load();
    } catch (e) { show(e.message); }
  }

  function closeDialog() {
    document.getElementById('client-dialog').close();
    syncModalScroll();
  }

  async function saveClient(e) {
    e.preventDefault();
    clearModalError(document.getElementById('client-dialog'));
    const id = document.getElementById('edit-id').value;
    const name = document.getElementById('client-name').value;
    const max_devices = Number(document.getElementById('device-limit').value);
    const c = id ? clients.find(x => x.id === id) : null;
    const prevLimits = c ? { expires_at: c.expires_at || null, monthly_quota_bytes: c.monthly_quota_bytes || null, rate_limit_kbps: c.rate_limit_kbps || null } : null;
    const limits = limitsFromForm(prevLimits);
    const limited = Object.values(limits).some(v => v !== null);
    const policy = document.getElementById('enrollment-policy').value;
    const standard_clients = document.getElementById('standard-clients').checked;
    const require_hardware = document.getElementById('require-hardware').checked;
    const access = accessFromForm();
    let created = null;
    const rollbacks = [];
    try {
      if (id) {
        const prevEnroll = { policy: c.enrollment || 'open', standard_clients: Boolean(c.standard_clients), require_hardware: Boolean(c.require_hardware) };
        const prevAccess = { allow: (c.access && c.access.allow) || [], deny: (c.access && c.access.deny) || [], group: (c.access && c.access.group) || null, exit: (c.access && c.access.exit) || null };
        if (!sameAccess(c.access || {}, access)) {
          await api('/api/clients/' + id + '/access', { method: 'PUT', body: JSON.stringify(access) });
          rollbacks.push(() => api('/api/clients/' + id + '/access', { method: 'PUT', body: JSON.stringify(prevAccess) }));
        }
        if (limitsFormChanged()) {
          await api('/api/clients/' + id + '/limits', { method: 'PUT', body: JSON.stringify(limits) });
          rollbacks.push(() => api('/api/clients/' + id + '/limits', { method: 'PUT', body: JSON.stringify(prevLimits) }));
        }
        if (prevEnroll.policy !== policy || prevEnroll.standard_clients !== standard_clients || prevEnroll.require_hardware !== require_hardware) {
          await api('/api/clients/' + id + '/enrollment', { method: 'PUT', body: JSON.stringify({ policy, standard_clients, require_hardware }) });
          rollbacks.push(() => api('/api/clients/' + id + '/enrollment', { method: 'PUT', body: JSON.stringify(prevEnroll) }));
        }
        if (c.name !== name || c.max_devices !== max_devices) {
          await api('/api/clients/' + id, { method: 'PUT', body: JSON.stringify({ name, max_devices, enabled: c.enabled }) });
        }
        rollbacks.length = 0;
        closeDialog();
        show(t('Client updated', '客户端已更新'));
      } else {
        created = await api('/api/clients', { method: 'POST', body: JSON.stringify({ name, max_devices }) });
        if (limited) await api('/api/clients/' + created.client.id + '/limits', { method: 'PUT', body: JSON.stringify(limits) });
        if (policy !== 'open' || standard_clients || require_hardware) {
          await api('/api/clients/' + created.client.id + '/enrollment', { method: 'PUT', body: JSON.stringify({ policy, standard_clients, require_hardware }) });
        }
        if (!sameAccess({}, access)) {
          await api('/api/clients/' + created.client.id + '/access', { method: 'PUT', body: JSON.stringify(access) });
        }
        const finished = created;
        created = null;
        closeDialog();
        showToken(finished.token, finished.client.name, finished.client.id);
      }
    } catch (err) {
      if (created) await api('/api/clients/' + created.client.id, { method: 'DELETE' }).catch(() => {});
      for (const undo of rollbacks.reverse()) await undo().catch(() => {});
      show(err.message);
      await load(true).catch(() => {});
      return;
    }
    await load(true).catch(() => {});
  }

  async function toggle(id) {
    const c = clients.find(x => x.id === id);
    if (!c) return;
    try {
      await api('/api/clients/' + id, { method: 'PUT', body: JSON.stringify({ name: c.name, max_devices: c.max_devices, enabled: !c.enabled }) });
      show(c.enabled ? t('Client disabled', '客户端已禁用') : t('Client enabled', '客户端已启用'));
      await load();
    } catch (e) { show(e.message); }
  }

  async function rotate(id) {
    const c = clients.find(x => x.id === id);
    if (!await askConfirm({
      title: t('Rotate client token', '轮换客户端令牌'),
      message: t('Rotate the token for "' + (c?.name || id) + '"? Active sessions will disconnect immediately.', '确定轮换「' + (c?.name || id) + '」的访问令牌？现有连接将立即断开，设备需导入新令牌。'),
      confirmLabel: t('Rotate token', '确认轮换'),
    })) return;
    try {
      const r = await api('/api/clients/' + id + '/token', { method: 'POST' });
      await load().catch(() => {});
      showToken(r.token, c?.name || '', id);
    } catch (e) { show(e.message); }
  }

  async function removeClient(id) {
    const c = clients.find(x => x.id === id);
    if (!c) return;
    if (!await askConfirm({
      title: t('Delete client', '删除客户端'),
      message: t('Permanently delete "' + c.name + '" and all enrolled devices?', '永久删除「' + c.name + '」及其全部已注册设备与流量记录？'),
      confirmLabel: t('Delete client', '确认删除'),
      requireMatch: c.name,
    })) return;
    try {
      await api('/api/clients/' + id, { method: 'DELETE' });
      expanded.delete(id);
      selectedClients.delete(id);
      show(t('Client deleted', '客户端已删除'));
      await load();
    } catch (e) { show(e.message); }
  }

  async function removeDevice(client, id) {
    const d = clients.find(x => x.id === client)?.devices.find(x => x.id === id);
    if (!await askConfirm({
      title: t('Forget device', '移除设备'),
      message: t('Forget "' + (d?.name || id) + '" and disconnect its active sessions now?', '移除设备「' + (d?.name || id) + '」并立即断开其活跃连接？'),
      confirmLabel: t('Forget device', '确认移除'),
    })) return;
    try {
      await api('/api/clients/' + client + '/devices/' + encodeURIComponent(id), { method: 'DELETE' });
      show(t('Device enrollment removed', '设备已移除'));
      await load();
    } catch (e) { show(e.message); }
  }

  function validPngDataUri(v) {
    return typeof v === 'string' && /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/.test(v);
  }

  function applyAccessQrMode(mode) {
    accessQrMode = mode === 'profile' && accessBundle?.profileUri ? 'profile' : 'invite';
    document.querySelectorAll('#access-mode-tabs [data-qr-mode]').forEach(b => b.classList.toggle('active', b.dataset.qrMode === accessQrMode));
    const qrWrap = document.getElementById('access-qr-wrap');
    const qrImg = document.getElementById('access-qr');
    const linkInput = document.getElementById('access-link');
    const linkLabel = document.getElementById('access-link-label');
    const copyBtn = document.getElementById('copy-access');
    const saveLink = document.getElementById('save-access-qr');
    const useProfile = accessQrMode === 'profile';
    const linkVal = useProfile ? (accessBundle?.profileUri || '') : (accessBundle?.inviteUrl || '');
    const imgVal = useProfile ? (accessBundle?.profileQr || '') : (accessBundle?.inviteQr || '');
    linkLabel.textContent = useProfile ? t('App profile URI (porta://)', 'App 配置链接（porta://）') : t('Download access link', '自助下载邀请链接');
    copyBtn.textContent = useProfile ? t('Copy profile URI', '复制配置链接') : t('Copy access link', '复制邀请链接');
    linkInput.value = linkVal;
    copyBtn.disabled = !linkVal;
    if (validPngDataUri(imgVal)) {
      qrImg.src = imgVal;
      qrWrap.hidden = false;
      saveLink.href = imgVal;
      saveLink.download = useProfile ? 'porta-profile-qr.png' : 'porta-download-access.png';
      saveLink.setAttribute('aria-disabled', 'false');
      saveLink.tabIndex = 0;
    } else {
      qrImg.removeAttribute('src');
      qrWrap.hidden = true;
      saveLink.removeAttribute('href');
      saveLink.setAttribute('aria-disabled', 'true');
      saveLink.tabIndex = -1;
    }
    document.getElementById('access-mode-tabs').hidden = !(accessBundle?.inviteUrl && accessBundle?.profileUri && validPngDataUri(accessBundle?.profileQr));
  }

  function clearClientAccess() {
    accessGeneration++;
    accessController?.abort();
    accessController = null;
    accessBundle = null;
    accessQrMode = 'invite';
    document.getElementById('access-qr-wrap').hidden = true;
    document.getElementById('access-qr').removeAttribute('src');
    document.getElementById('access-mode-tabs').hidden = true;
    document.getElementById('access-link-label').textContent = t('Download access link', '自助下载邀请链接');
    document.getElementById('access-link').value = '';
    document.getElementById('copy-access').textContent = t('Copy access link', '复制邀请链接');
    document.getElementById('copy-access').disabled = true;
    const save = document.getElementById('save-access-qr');
    save.removeAttribute('href');
    save.setAttribute('aria-disabled', 'true');
    save.tabIndex = -1;
    document.getElementById('access-status').textContent = '';
    document.getElementById('retry-access').hidden = true;
  }

  function clearToken() {
    clearClientAccess();
    rawClientToken = '';
    activeAccessClient = '';
    document.getElementById('copy-token-btn').disabled = true;
    document.getElementById('rotate-from-access').hidden = true;
    document.getElementById('token-fallback').value = '';
    document.getElementById('token-fallback-field').hidden = true;
    document.getElementById('access-fields').classList.remove('with-token');
  }

  function closeTokenDialog() {
    clearToken();
    document.getElementById('token-dialog').close();
    syncModalScroll();
  }

  function validateAccessPayload(result) {
    let url;
    try { url = new URL(result?.url); } catch { throw new Error('Invalid access response'); }
    const fragment = new URLSearchParams(url.hash.slice(1));
    const invite = fragment.get('invite');
    if (
      typeof result?.url !== 'string' ||
      url.protocol !== 'https:' ||
      url.origin !== location.origin ||
      url.pathname !== '/join' ||
      url.search ||
      url.username ||
      url.password ||
      [...fragment.keys()].length !== 1 ||
      !invite?.trim() ||
      invite.length > 4096 ||
      !validPngDataUri(result.image)
    ) throw new Error('Invalid access response');
    const profileUri = typeof result.profile_uri === 'string' && result.profile_uri.startsWith('porta://profile?') ? result.profile_uri : '';
    const profileQr = validPngDataUri(result.profile_qr) ? result.profile_qr : '';
    return { inviteUrl: url.href, inviteQr: result.image, profileUri, profileQr };
  }

  function showToken(value, name, clientId = '') {
    clearToken();
    rawClientToken = value;
    activeAccessClient = clientId;
    document.getElementById('copy-token-btn').disabled = !value;
    document.getElementById('rotate-from-access').hidden = !clientId;
    document.getElementById('access-title').textContent = name ? t('Share client access · ', '分享客户端访问 · ') + name : t('Share client access', '分享客户端访问');
    document.getElementById('access-subtitle').textContent = t(
      'Scan the access QR or copy its link. It remains valid until this client token is rotated, disabled, or deleted. Share privately.',
      '扫描二维码或复制邀请链接发给用户。令牌轮换、禁用或删除前持续有效，请私密分享。'
    );
    openModal('token-dialog', 'access-done');
    scheduleSecretIdleClear();
    generateClientAccess(true);
  }

  function openClientAccess(id) {
    const c = clients.find(x => x.id === id);
    if (!c) return;
    clearToken();
    activeAccessClient = id;
    document.getElementById('rotate-from-access').hidden = false;
    document.getElementById('access-title').textContent = t('Client access · ', '客户端访问凭据 · ') + c.name;
    document.getElementById('access-subtitle').textContent = t(
      'Scan the access QR or copy its link. Existing sessions stay connected unless you rotate the token.',
      '扫描二维码或复制邀请链接。除非轮换令牌，现有在线设备不受影响。'
    );
    openModal('token-dialog', 'access-done');
    scheduleSecretIdleClear();
    loadExistingClientAccess(id);
  }

  function retryClientAccess() {
    if (rawClientToken) generateClientAccess(false);
    else if (activeAccessClient) loadExistingClientAccess(activeAccessClient);
  }

  async function loadExistingClientAccess(id) {
    clearClientAccess();
    const generation = accessGeneration;
    const controller = new AbortController();
    const dialog = document.getElementById('token-dialog');
    const status = document.getElementById('access-status');
    if (!dialog.open || !id) return;
    if (location.protocol !== 'https:') {
      status.textContent = t('Open the HTTPS admin portal to generate an access link and QR code.', '请通过 HTTPS 打开管理后台以生成邀请链接与二维码。');
      return;
    }
    accessController = controller;
    status.textContent = t('Loading client access link and QR…', '正在加载邀请链接与二维码…');
    try {
      const result = await api('/api/clients/' + encodeURIComponent(id) + '/share', {
        method: 'POST',
        cache: 'no-store',
        signal: controller.signal,
        body: JSON.stringify({ origin: location.origin }),
      });
      if (generation !== accessGeneration || !dialog.open) return;
      if (typeof result?.token === 'string' && result.token) {
        rawClientToken = result.token;
        document.getElementById('copy-token-btn').disabled = false;
      }
      accessBundle = validateAccessPayload(result);
      applyAccessQrMode('invite');
      status.textContent = result.enabled === false
        ? t('Client is currently disabled — enable it before signing in or connecting.', '该客户端已禁用，需先启用才可登录或连接。')
        : t('Active client credentials. Existing devices stay connected.', '凭据有效，已有设备保持在线。');
    } catch (error) {
      if (generation !== accessGeneration || !dialog.open || error.name === 'AbortError') return;
      status.textContent = error.message || t('Client access link unavailable.', '无法获取客户端邀请链接。');
      if (!error.body?.missing_saved_token) document.getElementById('retry-access').hidden = false;
    } finally {
      if (accessController === controller) accessController = null;
    }
  }

  async function generateClientAccess(isFresh = false) {
    clearClientAccess();
    const generation = accessGeneration;
    const controller = new AbortController();
    const dialog = document.getElementById('token-dialog');
    const status = document.getElementById('access-status');
    if (!dialog.open || !rawClientToken) return;
    if (location.protocol !== 'https:') {
      status.textContent = t('Use HTTPS administration to create an access link and QR code. You can still copy the token below.', '请通过 HTTPS 管理后台生成邀请链接和二维码，下方仍可复制令牌。');
      return;
    }
    accessController = controller;
    status.textContent = t('Preparing access link and QR…', '正在生成邀请链接与二维码…');
    try {
      const result = await api('/api/client-access', {
        method: 'POST',
        cache: 'no-store',
        signal: controller.signal,
        body: JSON.stringify({ origin: location.origin, token: rawClientToken }),
      });
      if (generation !== accessGeneration || !dialog.open) return;
      accessBundle = validateAccessPayload(result);
      applyAccessQrMode('invite');
      status.textContent = isFresh
        ? t('New client token is active. Scan the QR or copy the access link.', '新令牌已生效，请扫码或复制邀请链接。')
        : t('Ready to share privately.', '已就绪，请私密分享。');
    } catch (error) {
      if (generation === accessGeneration && dialog.open && error.name !== 'AbortError') {
        status.textContent = t('Access link unavailable. You can still copy the token or try again.', '无法生成邀请链接，您仍可复制令牌或重试。');
        document.getElementById('retry-access').hidden = false;
      }
    } finally {
      if (accessController === controller) accessController = null;
    }
  }

  async function copyAccessLink() {
    const value = document.getElementById('access-link').value;
    const generation = accessGeneration;
    const isProfile = accessQrMode === 'profile';
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      if (generation === accessGeneration) {
        document.getElementById('access-status').textContent = isProfile
          ? t('App profile URI copied. Import it in the Porta app.', '配置链接已复制，可在 Porta App 中直接导入。')
          : t('Access link copied. Share it privately.', '邀请链接已复制，请私密分享。');
      }
    } catch {
      if (generation === accessGeneration) {
        document.getElementById('access-link').select();
        document.getElementById('access-status').textContent = t('Select and copy the link above.', '请手动选择并复制上方链接。');
      }
    }
  }

  async function copyToken() {
    const generation = accessGeneration;
    if (!rawClientToken) return;
    try {
      await navigator.clipboard.writeText(rawClientToken);
      if (generation === accessGeneration) {
        document.getElementById('access-status').textContent = t('Token copied. Keep it private.', '访问令牌已复制，请妥善保管。');
      }
    } catch {
      if (generation === accessGeneration && rawClientToken) {
        document.getElementById('token-fallback-field').hidden = false;
        document.getElementById('access-fields').classList.add('with-token');
        const field = document.getElementById('token-fallback');
        field.value = rawClientToken;
        field.select();
        document.getElementById('access-status').textContent = t('Select and copy the token above.', '请手动选择并复制上方令牌。');
      }
    }
  }

  async function copyDeviceID(id) {
    try {
      await navigator.clipboard.writeText(id);
      show(t('Device ID copied', '设备 ID 已复制'));
    } catch {
      show(t('Could not copy device ID', '无法复制设备 ID'));
    }
  }

  function show(message) {
    const activeDialog = ALL_DIALOGS.map(id => document.getElementById(id)).reverse().find(d => d && d.open);
    if (activeDialog && showModalError(activeDialog, message)) return;
    const n = document.getElementById('notice');
    n.textContent = message;
    n.classList.add('show');
    clearTimeout(show.timer);
    show.timer = setTimeout(() => n.classList.remove('show'), 3200);
  }

  function setFilter(next) {
    filter = next;
    document.querySelectorAll('.toolbar [data-filter]').forEach(x => x.classList.toggle('active', x.dataset.filter === filter));
    render();
  }

  function setView(view) {
    for (const name of ['clients', 'analytics', 'admins', 'audit']) {
      const el = document.getElementById('view-' + name);
      if (el) el.hidden = name !== view;
    }
    document.querySelectorAll('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === view));
    const names = {
      clients: t('Clients', '客户端'),
      analytics: t('Analytics', '数据看板'),
      admins: t('Administrators', '管理员'),
      audit: t('Security & Audit', '安全与审计'),
    };
    document.getElementById('crumb-view').textContent = names[view] || view;
    if (view === 'analytics') loadAnalytics().catch(e => show(e.message));
    if (view === 'admins') loadAdmins().catch(e => show(e.message));
    if (view === 'audit') {
      loadSecurity().catch(() => {});
      loadAudit().catch(e => show(e.message));
    }
  }

  let latestAnalytics = null;
  let latestSecurity = null;

  function formatDurationShort(sec) {
    const s = Math.max(0, Number(sec) || 0);
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    return m + 'm';
  }

  function renderAnalytics() {
    const a = latestAnalytics;
    if (!a) return;
    const kpiEl = document.getElementById('analytics-kpis');
    const dnsPct = a.dns_total > 0 ? Math.round((a.dns_blocked * 100) / a.dns_total) : 0;
    if (kpiEl) {
      kpiEl.innerHTML =
        '<article class="stat"><div class="stat-head"><span>' + esc(t('Uptime', '运行时长')) + '</span><span class="stat-icon">⏱</span></div><strong>' + esc(formatDurationShort(a.uptime_seconds)) + '</strong><small>' + esc(t('Active tunnels: ', '当前在线隧道：')) + a.active_tunnels + '</small></article>' +
        '<article class="stat"><div class="stat-head"><span>' + esc(t('Process Health', '进程资源')) + '</span><span class="stat-icon">◈</span></div><strong>' + esc(bytes(a.resident_memory_bytes)) + '</strong><small>' + esc(t('Open FDs: ', '文件句柄：')) + a.open_fds + '</small></article>' +
        '<article class="stat"><div class="stat-head"><span>' + esc(t('HTTP Requests', 'HTTP 请求数')) + '</span><span class="stat-icon">⇄</span></div><strong>' + a.http_requests_total + '</strong><small>' + esc(t('5xx errors: ', '5xx 错误：')) + a.http_5xx_total + '</small></article>' +
        '<article class="stat"><div class="stat-head"><span>' + esc(t('Safe-DNS', 'Safe-DNS 拦截')) + '</span><span class="stat-icon">🛡</span></div><strong>' + a.dns_blocked + '</strong><small>' + dnsPct + '% ' + esc(t('of ', '占总解析 ')) + a.dns_total + ' (' + a.dns_blocklist_domains + ' ' + esc(t('rules', '规则')) + ')</small></article>';
    }

    const hourly = Array.isArray(a.hourly) ? a.hourly : [];
    const maxBytes = Math.max(1, ...hourly.map(b => (b.uploaded_bytes || 0) + (b.downloaded_bytes || 0)));
    const peakConns = Math.max(0, ...hourly.map(b => b.peak_active_tunnels || 0));
    const peakLabel = document.getElementById('analytics-peak-label');
    if (peakLabel) peakLabel.textContent = t('Peak: ' + peakConns + ' tunnels', '峰值并发：' + peakConns);
    const chartEl = document.getElementById('analytics-chart');
    if (chartEl) {
      const w = 480, h = 155, padB = 22, usableH = h - padB - 8;
      const colW = w / Math.max(1, hourly.length);
      const bars = hourly.map((b, i) => {
        const total = (b.uploaded_bytes || 0) + (b.downloaded_bytes || 0);
        const bh = Math.max(total > 0 ? 3 : 0, Math.round((total / maxBytes) * usableH));
        const x = (i * colW + 2).toFixed(1);
        const bw = Math.max(4, colW - 4).toFixed(1);
        const y = (h - padB - bh).toFixed(1);
        const label = i % 4 === 0 ? '<text x="' + (i * colW + colW / 2).toFixed(1) + '" y="' + (h - 5) + '" text-anchor="middle" fill="var(--muted)" font-size="9">' + esc(b.label) + '</text>' : '';
        return '<g><rect x="' + x + '" y="' + y + '" width="' + bw + '" height="' + bh + '" rx="3" fill="var(--violet)"><title>' + esc(b.label + ' UTC · ' + bytes(total) + ' · peak ' + (b.peak_active_tunnels || 0)) + '</title></rect>' + label + '</g>';
      }).join('');
      chartEl.innerHTML = '<svg class="chart-svg" viewBox="0 0 ' + w + ' ' + h + '" role="img" aria-label="24-hour traffic chart">' + bars + '</svg>';
    }

    const transEl = document.getElementById('analytics-transports');
    if (transEl) {
      const counts = a.connections_by_transport || {};
      const total = Math.max(1, Object.values(counts).reduce((s, v) => s + (Number(v) || 0), 0));
      const labels = { h3: 'HTTP/3 MASQUE', h2: 'HTTP/2', ws: 'WebSocket', proxy: 'HTTPS Proxy' };
      const colors = { h3: 'green', h2: '', ws: 'amber', proxy: '' };
      transEl.innerHTML = ['h3', 'h2', 'ws', 'proxy'].map(k => {
        const val = Number(counts[k]) || 0;
        const pct = Math.round((val * 100) / total);
        return '<div class="bar-row"><span>' + esc(labels[k]) + '</span><div class="bar-track"><span class="bar-fill ' + colors[k] + '" style="width:' + pct + '%"></span></div><span class="mono">' + val + ' (' + pct + '%)</span></div>';
      }).join('');
    }

    const reasonsEl = document.getElementById('analytics-reasons');
    if (reasonsEl) {
      const parts = [];
      for (const [k, v] of Object.entries(a.disconnect_reasons || {})) {
        parts.push('<span class="submetric inline"><strong>disconnect:' + esc(k) + '</strong> ' + v + '</span>');
      }
      for (const [k, v] of Object.entries(a.auth_denials || {})) {
        parts.push('<span class="warning">deny:' + esc(k) + ' · ' + v + '</span>');
      }
      reasonsEl.innerHTML = parts.length ? parts.join(' ') : '<span class="submetric">' + esc(t('No disconnects or denials recorded yet.', '暂无断连或认证拒绝记录。')) + '</span>';
    }

    const topEl = document.getElementById('analytics-top-clients');
    if (topEl) {
      const top = Array.isArray(a.top_clients) ? a.top_clients : [];
      if (!top.length) {
        topEl.innerHTML = '<div class="submetric">' + esc(t('No client traffic recorded yet.', '暂无客户端流量记录。')) + '</div>';
      } else {
        topEl.innerHTML =
          '<table class="device-table"><thead><tr><th>' + esc(t('Client', '客户端')) + '</th><th>' + esc(t('Online', '在线')) + '</th><th>' + esc(t('Upload', '上行')) + '</th><th>' + esc(t('Download', '下行')) + '</th><th>' + esc(t('Total', '合计')) + '</th></tr></thead><tbody>' +
          top.map(c =>
            '<tr><td><strong>' + esc(c.name) + '</strong></td><td>' + c.active_sessions + '</td><td class="up">' + esc(bytes(c.bytes_uploaded)) + '</td><td class="down">' + esc(bytes(c.bytes_downloaded)) + '</td><td><strong>' + esc(bytes(c.total_bytes)) + '</strong></td></tr>'
          ).join('') + '</tbody></table>';
      }
    }
  }

  async function loadAnalytics() {
    latestAnalytics = await api('/api/analytics');
    renderAnalytics();
  }

  function renderSecurity() {
    const el = document.getElementById('security-posture');
    const s = latestSecurity;
    if (!el || !s) return;
    const chain = s.audit_chain;
    const chainCls = !chain ? 'sec-warn' : chain.valid ? 'sec-ok' : 'sec-bad';
    const chainTxt = !chain
      ? t('Unavailable', '未启用')
      : chain.valid
        ? t('Intact (' + chain.verified_events + ')', '完整（' + chain.verified_events + ' 条）')
        : t('TAMPERED', '检测到篡改');
    const abuse = s.abuse;
    const throttled = abuse ? abuse.actively_throttled : 0;
    const totpPct = s.admin_count > 0 ? Math.round((s.totp_admin_count * 100) / s.admin_count) : 0;
    const certDays = s.tls_cert_days_remaining;
    const certCls = certDays == null ? '' : certDays <= 7 ? 'sec-bad' : certDays <= 14 ? 'sec-warn' : 'sec-ok';
    el.innerHTML =
      '<article class="sec-card"><small>' + esc(t('Audit Hash Chain', '审计防篡改哈希链')) + '</small><strong class="' + chainCls + '">' + esc(chainTxt) + '</strong><span>' + esc(chain && chain.error ? chain.error : (chain && chain.latest_hash ? 'SHA-256 · ' + chain.latest_hash.slice(0, 12) + '…' : t('SHA-256 chained JSONL', 'SHA-256 链式防篡改'))) + '</span></article>' +
      '<article class="sec-card"><small>' + esc(t('AbuseGuard Limiter', '暴力破解防护')) + '</small><strong class="' + (throttled > 0 ? 'sec-warn' : 'sec-ok') + '">' + throttled + ' ' + esc(t('throttled', '限流中')) + '</strong><span>' + esc(t('Tracked buckets: ', '活跃桶：')) + (abuse ? abuse.tracked_entries : 0) + '</span></article>' +
      '<article class="sec-card"><small>' + esc(t('Admin 2FA Coverage', '管理员 2FA 覆盖率')) + '</small><strong class="' + (s.admin_count > 0 && s.totp_admin_count === s.admin_count ? 'sec-ok' : 'sec-warn') + '">' + s.totp_admin_count + ' / ' + s.admin_count + ' (' + totpPct + '%)</strong><span>' + esc(t('Hardware-key clients: ', '硬件密钥客户：')) + s.hardware_enforced_clients + '/' + s.total_clients + '</span></article>' +
      '<article class="sec-card"><small>' + esc(t('TLS & Web Headers', 'TLS 与 Web 安全头')) + '</small><strong class="' + certCls + '">' + esc(certDays != null ? certDays + t('d remaining', ' 天到期') : t('HSTS + CSP Self', 'HSTS + 严格 CSP')) + '</strong><span>' + esc(s.alert_webhook_configured ? t('Alert webhook: Active', '实时告警 Webhook：已启用') : t('Alert webhook: Not set', '实时告警 Webhook：未配置')) + '</span></article>';
  }

  async function loadSecurity() {
    latestSecurity = await api('/api/security');
    renderSecurity();
  }

  async function verifyAuditChainNow() {
    try {
      const res = await api('/api/audit/verify');
      if (latestSecurity) {
        latestSecurity.audit_chain = res;
        renderSecurity();
      }
      show(res.valid
        ? t('Audit hash chain verified: ' + res.verified_events + ' chained event(s) intact.', '审计哈希链校验通过：' + res.verified_events + ' 条链式记录完整无篡改。')
        : t('Audit chain verification FAILED: ' + (res.error || 'unknown'), '审计哈希链校验失败：' + (res.error || '未知错误')));
    } catch (e) {
      show(e.message);
    }
  }

  async function loadMe() {
    me = await api('/api/me').catch(() => null);
    if (!me) return;
    document.getElementById('whoami').innerHTML =
      esc(t('Signed in as ', '当前账号：')) + '<strong>' + esc(me.name) + '</strong> · ' + esc(me.role);
    const named = me.kind !== 'token';
    document.getElementById('totp-button').hidden = !(named && me.kind === 'admin' && !me.totp);
    document.getElementById('password-button').hidden = !(named && me.kind === 'admin');
    document.querySelector('[data-view=admins]').hidden = !(me.admins && me.role === 'owner');
    document.querySelector('[data-view=audit]').hidden = !(me.audit && me.role !== 'viewer');
    syncReadOnlyControls();
    render();
  }

  async function loadAdmins() {
    const data = await api('/api/admins');
    admins = data.admins || [];
    const root = document.getElementById('admins');
    if (!admins.length) {
      root.innerHTML = '<div class="empty">' + esc(t('No administrators yet. Create an owner account for yourself.', '暂无具名管理员。建议为自己创建 Owner 账号以留存审计记录。')) + '</div>';
      return;
    }
    root.innerHTML =
      '<div class="table-wrap"><table class="client-table"><thead><tr>' +
      '<th>' + esc(t('Administrator', '管理员')) + '</th>' +
      '<th>' + esc(t('Role', '角色')) + '</th>' +
      '<th>' + esc(t('Sign-in', '认证方式')) + '</th>' +
      '<th>' + esc(t('Created', '创建时间')) + '</th><th></th></tr></thead><tbody>' +
      admins.map(a =>
        '<tr class="client-row"><td><div class="client-name">' + esc(a.username) + '</div>' +
        (a.disabled ? '<span class="status off">' + esc(t('Disabled', '已禁用')) + '</span>' : '') + '</td>' +
        '<td>' + esc(a.role) + '</td>' +
        '<td>' + [a.password ? t('Password', '密码') : '', a.totp ? t('Two-factor', '双因素') : '', a.sso_email ? 'SSO ' + esc(a.sso_email) : ''].filter(Boolean).join(' · ') + '</td>' +
        '<td>' + esc(time(a.created_at)) + '</td>' +
        '<td><div class="row-actions">' +
        '<button type="button" class="secondary" data-admin-action="edit" data-admin="' + esc(a.id) + '">' + esc(t('Edit', '编辑')) + '</button>' +
        (a.totp ? '<button type="button" class="secondary" data-admin-action="totp" data-admin="' + esc(a.id) + '">' + esc(t('Reset 2FA', '重置 2FA')) + '</button>' : '') +
        '<button type="button" class="danger" data-admin-action="delete" data-admin="' + esc(a.id) + '">' + esc(t('Delete', '删除')) + '</button>' +
        '</div></td></tr>'
      ).join('') + '</tbody></table></div>';
  }

  function openAdmin(id) {
    const a = admins.find(x => x.id === id);
    document.getElementById('admin-title').textContent = a ? t('Edit administrator', '编辑管理员') : t('New administrator', '新建管理员');
    document.getElementById('admin-id').value = a ? a.id : '';
    const u = document.getElementById('admin-username');
    u.value = a ? a.username : '';
    u.disabled = Boolean(a);
    document.getElementById('admin-role').value = a ? a.role : 'operator';
    document.getElementById('admin-password').value = '';
    document.getElementById('admin-password').placeholder = a ? t('Leave blank to keep current password', '留空则保持原密码') : t('At least 12 characters', '至少 12 位字符');
    document.getElementById('admin-sso').value = a ? a.sso_email || '' : '';
    document.getElementById('admin-disabled').checked = Boolean(a && a.disabled);
    openModal('admin-dialog', a ? 'admin-role' : 'admin-username');
  }

  async function saveAdmin(e) {
    e.preventDefault();
    const id = document.getElementById('admin-id').value;
    const body = {
      role: document.getElementById('admin-role').value,
      sso_email: document.getElementById('admin-sso').value.trim(),
      disabled: document.getElementById('admin-disabled').checked,
    };
    const password = document.getElementById('admin-password').value;
    if (password) body.password = password;
    if (!id) body.username = document.getElementById('admin-username').value.trim();
    try {
      await api(id ? '/api/admins/' + encodeURIComponent(id) : '/api/admins', { method: id ? 'PUT' : 'POST', body: JSON.stringify(body) });
      document.getElementById('admin-dialog').close();
      syncModalScroll();
      show(id ? t('Administrator updated', '管理员已更新') : t('Administrator created', '管理员已创建'));
      await loadAdmins();
    } catch (err) { show(err.message); }
  }

  function renderAudit() {
    const root = document.getElementById('audit');
    const q = (document.getElementById('audit-search')?.value || '').trim().toLowerCase();
    const outcome = document.getElementById('audit-outcome')?.value || 'all';
    const category = document.getElementById('audit-category')?.value || 'all';
    const filtered = auditEvents.filter(ev => {
      if (outcome === 'ok' && ev.outcome !== 'ok') return false;
      if (outcome === 'issues' && ev.outcome === 'ok') return false;
      const act = String(ev.action || '').toLowerCase();
      const isAuth = act.includes('sign_in') || act.includes('auth') || act.includes('totp') || act.includes('password');
      const isAdminMutation = !isAuth && (
        act.includes('/api/clients') ||
        act.includes('/api/client-access') ||
        act.includes('/api/admins') ||
        act.startsWith('client.') ||
        act.startsWith('admin.')
      );
      if (category === 'admin' && !isAdminMutation) return false;
      if (category === 'auth' && !isAuth) return false;
      if (category === 'tunnel' && !act.startsWith('tunnel.') && !act.startsWith('portal.')) return false;
      if (!q) return true;
      const actorStr = [ev.actor?.kind, ev.actor?.name, ev.actor?.id].filter(Boolean).join(' ').toLowerCase();
      return actorStr.includes(q) || act.includes(q) || String(ev.target || '').toLowerCase().includes(q) || String(ev.address || '').toLowerCase().includes(q);
    });
    const countEl = document.getElementById('audit-count');
    if (countEl) countEl.textContent = t(filtered.length + ' of ' + auditEvents.length, '显示 ' + filtered.length + ' / ' + auditEvents.length);
    if (!filtered.length) {
      root.innerHTML = '<div class="empty">' + esc(t('No matching audit events.', '没有匹配的审计记录。')) + '</div>';
      return;
    }
    root.innerHTML =
      '<div class="table-wrap"><table class="client-table"><thead><tr>' +
      '<th>' + esc(t('Time', '时间')) + '</th>' +
      '<th>' + esc(t('Actor', '操作者')) + '</th>' +
      '<th>' + esc(t('Action', '动作')) + '</th>' +
      '<th>' + esc(t('Target', '目标')) + '</th>' +
      '<th>' + esc(t('Outcome', '结果')) + '</th>' +
      '<th>' + esc(t('Address', '来源 IP')) + '</th></tr></thead><tbody>' +
      filtered.map(ev =>
        '<tr><td>' + esc(new Date(ev.time).toLocaleString()) + '</td>' +
        '<td>' + esc(ev.actor.kind) + (ev.actor.name ? ' · ' + esc(ev.actor.name) : ev.actor.id ? ' · ' + esc(ev.actor.id) : '') + '</td>' +
        '<td><code>' + esc(ev.action) + '</code></td>' +
        '<td>' + esc(ev.target || '') + '</td>' +
        '<td><span class="audit-outcome ' + esc(ev.outcome) + '">' + esc(ev.outcome) + '</span></td>' +
        '<td class="mono">' + esc(ev.address || '') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
  }

  async function loadAudit() {
    const data = await api('/api/audit?limit=300');
    auditEvents = data.events || [];
    renderAudit();
  }

  async function startTotp() {
    try {
      const res = await api('/api/me/totp', { method: 'POST' });
      document.getElementById('totp-qr').src = res.qr_code;
      document.getElementById('totp-secret').textContent = res.secret;
      document.getElementById('totp-code').value = '';
      openModal('totp-dialog', 'totp-code');
    } catch (e) { show(e.message); }
  }

  async function confirmTotp(e) {
    e.preventDefault();
    try {
      await api('/api/me/totp', { method: 'PUT', body: JSON.stringify({ code: document.getElementById('totp-code').value }) });
      document.getElementById('totp-dialog').close();
      syncModalScroll();
      show(t('Two-factor authentication is on', '已开启双因素认证'));
      await loadMe();
    } catch (err) { show(err.message); }
  }

  function changePassword() {
    document.getElementById('current-password').value = '';
    document.getElementById('new-password').value = '';
    openModal('password-dialog', 'current-password');
  }

  function closePasswordDialog() {
    document.getElementById('password-dialog').close();
    syncModalScroll();
  }

  async function submitPasswordChange(e) {
    e.preventDefault();
    const current = document.getElementById('current-password').value;
    const password = document.getElementById('new-password').value;
    if (!current || !password) return;
    try {
      await api('/api/me/password', { method: 'PUT', body: JSON.stringify({ current, password }) });
      closePasswordDialog();
      show(t('Password changed', '密码已更新'));
    } catch (err) { show(err.message); }
  }

  // --- Wire all DOM events (strict CSP: zero inline event handlers) ---
  document.getElementById('totp-button').addEventListener('click', startTotp);
  document.getElementById('password-button').addEventListener('click', changePassword);
  document.getElementById('batch-create-btn').addEventListener('click', openBatchCreate);
  document.getElementById('new-client-btn').addEventListener('click', openCreate);
  document.getElementById('export-csv-btn').addEventListener('click', () => exportClientsCsv());
  document.getElementById('refresh-clients-btn').addEventListener('click', () => load().catch(e => show(e.message)));
  document.getElementById('search').addEventListener('input', render);
  document.getElementById('sort').addEventListener('change', render);
  document.getElementById('new-admin-btn').addEventListener('click', () => openAdmin());
  document.getElementById('refresh-analytics-btn')?.addEventListener('click', () => loadAnalytics().catch(e => show(e.message)));
  document.getElementById('verify-audit-btn')?.addEventListener('click', verifyAuditChainNow);
  document.getElementById('refresh-audit-btn').addEventListener('click', () => {
    loadSecurity().catch(() => {});
    loadAudit().catch(e => show(e.message));
  });
  document.getElementById('audit-search').addEventListener('input', renderAudit);
  document.getElementById('audit-outcome').addEventListener('change', renderAudit);
  document.getElementById('audit-category').addEventListener('change', renderAudit);

  document.querySelectorAll('.stat[data-stat-filter]').forEach(card => {
    card.addEventListener('click', () => setFilter(card.dataset.statFilter));
  });

  document.getElementById('bulk-bar').addEventListener('click', e => {
    const btn = e.target.closest('[data-bulk-action]');
    if (!btn) return;
    if (btn.dataset.bulkAction === 'clear') {
      selectedClients.clear();
      render();
      return;
    }
    runBulkAction(btn.dataset.bulkAction);
  });

  document.getElementById('pending-approvals-bar').addEventListener('click', e => {
    const btn = e.target.closest('[data-pending-action]');
    if (!btn) return;
    reviewDevice(btn.dataset.client, btn.dataset.device, btn.dataset.pendingAction);
  });

  document.querySelector('.toolbar .filters').addEventListener('click', e => {
    const b = e.target.closest('[data-filter]');
    if (b) setFilter(b.dataset.filter);
  });

  document.querySelector('.side-nav').addEventListener('click', e => {
    const b = e.target.closest('[data-view]');
    if (b) setView(b.dataset.view);
  });

  document.getElementById('clients').addEventListener('change', e => {
    if (e.target.id === 'select-all-clients') {
      const visible = getFilteredClients();
      if (e.target.checked) visible.forEach(c => selectedClients.add(c.id));
      else visible.forEach(c => selectedClients.delete(c.id));
      render();
      return;
    }
    const id = e.target.dataset?.selectClient;
    if (id) {
      if (e.target.checked) selectedClients.add(id);
      else selectedClients.delete(id);
      renderBulkBar();
      syncSelectAllCheckbox();
      const row = e.target.closest('.client-row');
      if (row) row.classList.toggle('selected', e.target.checked);
    }
  });

  document.getElementById('clients').addEventListener('click', e => {
    const b = e.target.closest('button[data-action]');
    if (!b) return;
    const id = b.dataset.client;
    const action = b.dataset.action;
    if (action === 'overflow') {
      e.stopPropagation();
      openOverflowId = openOverflowId === id ? '' : id;
      render();
      return;
    }
    if (openOverflowId) {
      openOverflowId = '';
      document.querySelectorAll('.overflow-menu').forEach(m => { m.hidden = true; });
      document.querySelectorAll('.overflow-trigger').forEach(tr => tr.setAttribute('aria-expanded', 'false'));
    }
    const dispatch = {
      expand: () => { expanded.has(id) ? expanded.delete(id) : expanded.add(id); render(); },
      access: () => openClientAccess(id),
      edit: () => openEdit(id),
      rotate: () => rotate(id),
      toggle: () => toggle(id),
      delete: () => removeClient(id),
      device: () => removeDevice(id, b.dataset.device),
      'copy-device': () => copyDeviceID(b.dataset.device),
      approve: () => reviewDevice(id, b.dataset.device, 'approve'),
      subnets: () => editSubnets(id, b.dataset.device),
      deny: () => reviewDevice(id, b.dataset.device, 'deny'),
    };
    if (dispatch[action]) dispatch[action]();
  });

  document.addEventListener('click', e => {
    if (openOverflowId && !e.target.closest('.overflow-wrap')) {
      openOverflowId = '';
      render();
    }
  });

  document.getElementById('admins').addEventListener('click', async e => {
    const b = e.target.closest('[data-admin-action]');
    if (!b) return;
    const id = b.dataset.admin;
    const a = admins.find(x => x.id === id);
    if (b.dataset.adminAction === 'edit') return openAdmin(id);
    if (!a) return;
    try {
      if (b.dataset.adminAction === 'totp') {
        if (!await askConfirm({
          title: t('Reset two-factor authentication', '重置双因素认证'),
          message: t('Turn off two-factor authentication for "' + a.username + '"?', '关闭管理员「' + a.username + '」的双因素认证？'),
          confirmLabel: t('Reset 2FA', '重置 2FA'),
        })) return;
        await api('/api/admins/' + encodeURIComponent(id) + '/totp', { method: 'DELETE' });
        show(t('Two-factor authentication reset', '双因素认证已重置'));
      } else {
        if (!await askConfirm({
          title: t('Delete administrator', '删除管理员'),
          message: t('Permanently delete administrator "' + a.username + '"?', '永久删除管理员「' + a.username + '」？'),
          confirmLabel: t('Delete administrator', '确认删除'),
          requireMatch: a.username,
        })) return;
        await api('/api/admins/' + encodeURIComponent(id), { method: 'DELETE' });
        show(t('Administrator deleted', '管理员已删除'));
      }
      await loadAdmins();
    } catch (err) { show(err.message); }
  });

  // Dialog forms and buttons
  document.getElementById('admin-form').addEventListener('submit', saveAdmin);
  document.getElementById('admin-cancel').addEventListener('click', () => { document.getElementById('admin-dialog').close(); syncModalScroll(); });
  document.getElementById('totp-form').addEventListener('submit', confirmTotp);
  document.getElementById('totp-cancel').addEventListener('click', () => { document.getElementById('totp-dialog').close(); syncModalScroll(); });
  document.getElementById('client-form').addEventListener('submit', saveClient);
  document.getElementById('client-cancel').addEventListener('click', closeDialog);
  document.getElementById('share-client-access').addEventListener('click', () => openClientAccess(document.getElementById('edit-id').value));
  document.getElementById('open-enrollment').addEventListener('click', () => openEnrollmentWindow(document.getElementById('edit-id').value));
  document.getElementById('reset-usage').addEventListener('click', () => resetUsage(document.getElementById('edit-id').value));
  document.getElementById('disconnect-client').addEventListener('click', () => disconnectNow(document.getElementById('edit-id').value));
  document.getElementById('retry-access').addEventListener('click', retryClientAccess);
  document.getElementById('copy-access').addEventListener('click', copyAccessLink);
  document.getElementById('copy-token-btn').addEventListener('click', copyToken);
  document.getElementById('rotate-from-access').addEventListener('click', () => { if (activeAccessClient) rotate(activeAccessClient); });
  document.getElementById('access-done').addEventListener('click', closeTokenDialog);
  document.getElementById('access-mode-tabs').addEventListener('click', e => {
    const b = e.target.closest('[data-qr-mode]');
    if (b) applyAccessQrMode(b.dataset.qrMode);
  });
  document.getElementById('subnets-form').addEventListener('submit', saveSubnets);
  document.getElementById('subnets-cancel').addEventListener('click', closeSubnetsDialog);
  document.getElementById('password-form').addEventListener('submit', submitPasswordChange);
  document.getElementById('password-cancel').addEventListener('click', closePasswordDialog);
  document.getElementById('confirm-form').addEventListener('submit', e => {
    e.preventDefault();
    if (confirmRequiredMatch && document.getElementById('confirm-match-input').value !== confirmRequiredMatch) return;
    finishConfirmDialog(true);
  });
  document.getElementById('confirm-cancel').addEventListener('click', () => finishConfirmDialog(false));
  document.getElementById('confirm-match-input').addEventListener('input', syncConfirmButton);
  document.getElementById('batch-form').addEventListener('submit', runBatchCreate);
  document.getElementById('batch-download-csv').addEventListener('click', downloadBatchCsv);
  document.getElementById('batch-close').addEventListener('click', closeBatchDialog);

  for (const id of ALL_DIALOGS) {
    const dialog = document.getElementById(id);
    dialog.addEventListener('close', () => {
      if (id === 'token-dialog' && !dialog.open) clearToken();
      if (id === 'confirm-dialog' && confirmResolver) finishConfirmDialog(false);
      syncModalScroll();
    });
    dialog.addEventListener('cancel', () => {
      if (id === 'token-dialog') clearToken();
      if (id === 'confirm-dialog') finishConfirmDialog(false);
    });
  }

  addEventListener('pagehide', () => {
    clearToken();
    batchCreatedRows = [];
    ALL_DIALOGS.forEach(id => {
      const dlg = document.getElementById(id);
      if (dlg && dlg.open) dlg.close();
    });
    syncModalScroll();
  });

  // Keyboard productivity shortcuts: `/` search, `Esc` clear/close, `n` new client
  document.addEventListener('keydown', e => {
    const anyModal = ALL_DIALOGS.some(id => document.getElementById(id)?.open);
    if (anyModal) return;
    const tag = (e.target && e.target.tagName || '').toLowerCase();
    const typing = tag === 'input' || tag === 'textarea' || tag === 'select';
    if (e.key === 'Escape') {
      if (openOverflowId) { openOverflowId = ''; render(); return; }
      const search = document.getElementById('search');
      if (search && search.value) { search.value = ''; render(); }
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === '/') {
      e.preventDefault();
      const target = !document.getElementById('view-audit').hidden
        ? document.getElementById('audit-search')
        : document.getElementById('search');
      if (target) target.focus();
    } else if (e.key === 'n' && !document.getElementById('view-clients').hidden && !isReadOnly()) {
      e.preventDefault();
      openCreate();
    }
  });

  PW.onChange(() => {
    if (me) {
      document.getElementById('whoami').innerHTML =
        esc(t('Signed in as ', '当前账号：')) + '<strong>' + esc(me.name) + '</strong> · ' + esc(me.role);
    }
    if (gatewayInfo) {
      renderRouting(gatewayInfo);
      renderFederation(gatewayInfo);
    }
    render();
    if (!document.getElementById('view-analytics').hidden) renderAnalytics();
    if (!document.getElementById('view-audit').hidden) {
      renderSecurity();
      renderAudit();
    }
    if (!document.getElementById('view-admins').hidden && admins.length) loadAdmins().catch(() => {});
  });

  loadMe();
  load().catch(e => show(e.message));
  refreshTimer = setInterval(() => load(true), 15000);
})();
