(() => {
  'use strict';

  const PW = window.PortaWeb || {
    lang: 'en',
    t: (en) => en,
    onChange: () => {},
  };
  const t = (en, zh) => PW.t(en, zh);

  function detectClientOs() {
    const ua = navigator.userAgent || '';
    const plat = (navigator.platform || '').toLowerCase();
    if (/android/i.test(ua)) return 'android';
    if (/iphone|ipad|ipod/i.test(ua) || (plat === 'macintel' && navigator.maxTouchPoints > 1)) return 'ios';
    if (/macintosh|mac os x/i.test(ua)) return 'macos';
    if (/windows/i.test(ua)) return 'windows';
    if (/linux/i.test(ua)) return 'linux';
    return 'other';
  }

  function detectArch() {
    const ua = (navigator.userAgent || '').toLowerCase();
    if (/arm64|aarch64|armv8/.test(ua)) return 'arm64';
    if (/armv7|armeabi/.test(ua)) return 'armv7';
    return 'amd64';
  }

  // --- 1. Smart OS download recommendation + collapsible Other Platforms ---
  const clientOs = detectClientOs();
  const clientArch = detectArch();
  const filesSection = document.getElementById('download-files');
  const setupSection = document.getElementById('client-setup');

  function matchScore(row) {
    const link = row.querySelector('a.download-button')?.getAttribute('href') || '';
    if (clientOs === 'android') {
      if (clientArch === 'armv7' && link.includes('armeabi-v7a.apk')) return 100;
      if (link.includes('arm64-v8a.apk')) return 95;
      if (link.includes('.apk')) return 60;
    } else if (clientOs === 'windows') {
      if (clientArch === 'arm64' && link.includes('windows-arm64.zip')) return 100;
      if (link.includes('windows-amd64.zip')) return 95;
      if (link.includes('windows-')) return 60;
    } else if (clientOs === 'linux') {
      if (clientArch === 'arm64' && link.includes('linux-arm64')) return 100;
      if (link.includes('desktop-linux-amd64')) return 95;
      if (link.includes('linux-amd64')) return 80;
    }
    return 0;
  }

  let osBannerEl = null;
  let otherDetailsEl = null;
  let otherSummaryEl = null;
  let recommendedBadgeEl = null;

  function applySmartDownloads() {
    if (!filesSection) return;
    const rows = Array.from(filesSection.querySelectorAll(':scope > article.download-row'));
    if (!rows.length) return;

    let bestRow = null;
    let bestScore = 0;
    for (const row of rows) {
      const score = matchScore(row);
      if (score > bestScore) {
        bestScore = score;
        bestRow = row;
      }
    }

    if (clientOs === 'ios' || clientOs === 'macos') {
      osBannerEl = document.createElement('div');
      osBannerEl.className = 'os-banner';
      filesSection.insertBefore(osBannerEl, rows[0]);
    }

    if (bestRow) {
      bestRow.classList.add('device-match');
      const line = bestRow.querySelector('.platform-line');
      if (line && !line.querySelector('.device-match-badge')) {
        const badge = document.createElement('span');
        badge.className = 'recommended device-match-badge';
        line.appendChild(badge);
        recommendedBadgeEl = badge;
      }
      filesSection.insertBefore(bestRow, rows[0]);
      const others = rows.filter(r => r !== bestRow);
      if (others.length) {
        otherDetailsEl = document.createElement('details');
        otherDetailsEl.className = 'other-platforms';
        otherSummaryEl = document.createElement('summary');
        const list = document.createElement('div');
        list.className = 'other-platforms-list';
        for (const r of others) list.appendChild(r);
        otherDetailsEl.appendChild(otherSummaryEl);
        otherDetailsEl.appendChild(list);
        filesSection.insertBefore(otherDetailsEl, setupSection || null);
      }
    }
    syncSmartDownloadLabels();
  }

  function syncSmartDownloadLabels() {
    if (recommendedBadgeEl) {
      recommendedBadgeEl.textContent = t('Recommended for this device', '适合当前设备');
    }
    if (otherSummaryEl && otherDetailsEl) {
      const count = otherDetailsEl.querySelectorAll('article.download-row').length;
      otherSummaryEl.textContent = t('Other platforms (' + count + ' packages) ▾', '其他平台与架构（' + count + ' 个安装包）▾');
    }
    if (osBannerEl) {
      const isMac = clientOs === 'macos';
      osBannerEl.innerHTML =
        '<div><strong>' +
        (isMac ? t('Using macOS?', '正在使用 macOS？') : t('Using iPhone or iPad?', '正在使用 iPhone / iPad？')) +
        '</strong><p>' +
        (isMac
          ? t('Install Porta for macOS (App Store / signed app), then click "Open in Porta" below to import your profile in one click.', '安装 Porta macOS 版后，直接点击下方「在 Porta 中一键导入」即可完成配置。')
          : t('Install Porta for iOS (App Store / TestFlight), then tap "Open in Porta" below or scan the QR code.', '安装 Porta iOS 版后，直接点击下方「在 Porta 中一键导入」或扫码导入。')) +
        '</p></div>';
    }
  }

  function renderOsSteps() {
    const list = document.getElementById('setup-steps');
    if (!list) return;
    const stepsByOs = {
      android: [
        t('Install the <strong>Android APK</strong> above and open <strong>Porta</strong>.', '安装上方推荐的 <strong>Android APK</strong> 并打开 <strong>Porta</strong>。'),
        t('Tap <strong>Open in Porta</strong> above (or <strong>Add profile → Scan QR</strong> from another screen).', '点击上方 <strong>在 Porta 中一键导入</strong>（或在另一台设备上 <strong>添加配置 → 扫描二维码</strong>）。'),
        t('Review your gateway and tap <strong>Save</strong>, then connect.', '确认网关信息并点击 <strong>保存</strong>，随后点击连接即可。'),
      ],
      ios: [
        t('Open <strong>Porta</strong> on your iPhone or iPad.', '在 iPhone 或 iPad 上打开 <strong>Porta</strong>。'),
        t('Tap <strong>Open in Porta</strong> above to pre-fill the profile, or tap <strong>Copy setup</strong> and paste it inside the app.', '点击上方 <strong>在 Porta 中一键导入</strong>，或点击 <strong>复制配置链接</strong> 后在 App 内粘贴导入。'),
        t('Allow the iOS VPN configuration prompt and connect.', '首次连接时允许系统的 VPN 配置授权即可开始使用。'),
      ],
      macos: [
        t('Launch <strong>Porta</strong> on your Mac.', '在 Mac 上打开 <strong>Porta</strong>。'),
        t('Click <strong>Open in Porta</strong> above (or copy setup and paste under <strong>Add profile</strong>).', '点击上方 <strong>在 Porta 中一键导入</strong>（或复制配置链接并在 <strong>添加配置</strong> 中粘贴）。'),
        t('Save the profile and allow the macOS Network Extension when prompted.', '保存配置并按系统提示允许 macOS 网络扩展即可连接。'),
      ],
      windows: [
        t('Extract the <strong>Windows ZIP</strong> package and run <strong>Porta</strong>.', '解压上方 <strong>Windows ZIP</strong> 安装包并启动 <strong>Porta</strong>。'),
        t('Click <strong>Open in Porta</strong> above, or click <strong>Copy setup</strong> and paste in <strong>Add profile</strong>.', '点击上方 <strong>在 Porta 中一键导入</strong>，或点击 <strong>复制配置链接</strong> 到 <strong>添加配置</strong> 中粘贴。'),
        t('Review the settings, click <strong>Save</strong>, and connect.', '核对配置后点击 <strong>保存</strong> 即可一键连接。'),
      ],
      linux: [
        t('Install the <strong>Linux Desktop</strong> archive or <code>porta-client</code> CLI binary above.', '解压上方 <strong>Linux 桌面版</strong> 或安装 <code>porta-client</code> 命令行程序。'),
        t('Click <strong>Open in Porta</strong> for the desktop app, or <strong>Copy CLI command</strong> below for terminal use.', '桌面端可直接点击 <strong>在 Porta 中一键导入</strong>，终端用户可点击下方 <strong>复制 CLI 命令</strong>。'),
        t('Save and connect when ready.', '保存后即可开始安全连接。'),
      ],
    };
    const steps = stepsByOs[clientOs] || stepsByOs.android;
    list.innerHTML = steps.map(s => '<li>' + s + '</li>').join('');
  }

  applySmartDownloads();

  // --- 2. On-demand credential fetch (zero plaintext token in initial HTML) ---
  const root = setupSection;
  if (!root) return;

  const server = document.getElementById('setup-server');
  const token = document.getElementById('setup-token');
  const reveal = document.getElementById('setup-reveal-token');
  const status = document.getElementById('setup-status');
  const openAppBtn = document.getElementById('setup-open-app');
  const copyUriBtn = document.getElementById('setup-copy-uri');
  const copyCliBtn = document.getElementById('setup-copy-cli');

  let active = true;
  let cachedSetup = null;
  let hideTokenTimer = null;

  async function ensureSetupSecrets() {
    if (cachedSetup) return cachedSetup;
    const resp = await fetch('/portal/api/setup', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
    });
    if (!resp.ok) {
      throw new Error(t('Could not load setup credentials (session may have expired).', '无法加载配置凭据，请刷新或重新登录。'));
    }
    const data = await resp.json();
    if (!active) return null;
    cachedSetup = {
      server: String(data.server || server?.value || ''),
      token: String(data.token || ''),
      setupUri: String(data.setup_uri || ''),
    };
    return cachedSetup;
  }

  function maskTokenField() {
    clearTimeout(hideTokenTimer);
    hideTokenTimer = null;
    if (!token) return;
    token.type = 'password';
    token.value = '';
    if (reveal) {
      reveal.textContent = t('Reveal token (30s)', '显示令牌（30 秒）');
      reveal.setAttribute('aria-pressed', 'false');
    }
  }

  function revealTokenTemporary(secret) {
    if (!token || !active || !secret) return;
    token.value = secret;
    token.type = 'text';
    if (reveal) {
      reveal.textContent = t('Hide token', '隐藏令牌');
      reveal.setAttribute('aria-pressed', 'true');
    }
    clearTimeout(hideTokenTimer);
    hideTokenTimer = setTimeout(() => {
      if (active) {
        maskTokenField();
        status.textContent = t('Token automatically hidden.', '令牌已自动隐藏。');
      }
    }, 30000);
  }

  let fallbackCopyEl = null;
  let fallbackHideTimer = null;

  function showCopyFallback(value, label) {
    if (!active || !value) return;
    if (!fallbackCopyEl) {
      fallbackCopyEl = document.createElement('input');
      fallbackCopyEl.type = 'text';
      fallbackCopyEl.readOnly = true;
      fallbackCopyEl.autocomplete = 'off';
      fallbackCopyEl.spellcheck = false;
      fallbackCopyEl.style.marginTop = '8px';
      status.parentNode?.insertBefore(fallbackCopyEl, status);
    }
    fallbackCopyEl.hidden = false;
    fallbackCopyEl.value = value;
    fallbackCopyEl.select();
    status.textContent = t('Clipboard blocked — select and copy ' + label + ' above (clears in 30s).', '浏览器阻止了自动剪贴板，请手动复制上方内容（30 秒后自动清除）。');
    clearTimeout(fallbackHideTimer);
    fallbackHideTimer = setTimeout(() => {
      if (fallbackCopyEl) {
        fallbackCopyEl.value = '';
        fallbackCopyEl.hidden = true;
      }
    }, 30000);
  }

  // Preserves Safari/WebKit transient user activation across async /portal/api/setup
  // by passing a Promise-backed ClipboardItem synchronously when available.
  async function copyAsyncText(valuePromiseFn, label, useTokenField = false) {
    if (!active) return;
    if (typeof ClipboardItem === 'function' && navigator.clipboard && typeof navigator.clipboard.write === 'function') {
      let resolvedValue = '';
      try {
        const blobPromise = Promise.resolve().then(async () => {
          const val = await valuePromiseFn();
          resolvedValue = val || '';
          if (!resolvedValue) throw new Error('empty');
          return new Blob([resolvedValue], { type: 'text/plain' });
        });
        await navigator.clipboard.write([new ClipboardItem({ 'text/plain': blobPromise })]);
        if (active && resolvedValue) {
          status.textContent = t(label + ' copied. Keep your credentials private.', label + '已复制，请妥善保管凭据。');
        }
        return;
      } catch (err) {
        if (!active) return;
        if (!resolvedValue) {
          if (err && err.message && err.message !== 'empty') {
            status.textContent = err.message;
          }
          return;
        }
        if (useTokenField) {
          revealTokenTemporary(resolvedValue);
          token.select();
          status.textContent = t('Select and copy the token above (auto-hides in 30s).', '请手动选择并复制上方令牌（30 秒后自动隐藏）。');
        } else {
          showCopyFallback(resolvedValue, label);
        }
        return;
      }
    }
    try {
      const value = await valuePromiseFn();
      if (!active || !value) return;
      try {
        await navigator.clipboard.writeText(value);
        if (active) {
          status.textContent = t(label + ' copied. Keep your credentials private.', label + '已复制，请妥善保管凭据。');
        }
      } catch {
        if (!active) return;
        if (useTokenField) {
          revealTokenTemporary(value);
          token.select();
          status.textContent = t('Select and copy the token above (auto-hides in 30s).', '请手动选择并复制上方令牌（30 秒后自动隐藏）。');
        } else {
          showCopyFallback(value, label);
        }
      }
    } catch (e) {
      if (active) status.textContent = e.message;
    }
  }

  document.getElementById('setup-copy-server')?.addEventListener('click', () => {
    copyAsyncText(async () => server?.value || '', t('Server', '网关地址'));
  });

  document.getElementById('setup-copy-token')?.addEventListener('click', () => {
    copyAsyncText(async () => {
      const secrets = await ensureSetupSecrets();
      return secrets?.token || '';
    }, t('Token', '访问令牌'), true);
  });

  reveal?.addEventListener('click', async () => {
    if (!active) return;
    if (token.type === 'text' && token.value) {
      maskTokenField();
      status.textContent = t('Token hidden.', '已重新隐藏令牌。');
      return;
    }
    try {
      const secrets = await ensureSetupSecrets();
      if (!secrets || !secrets.token || !active) return;
      revealTokenTemporary(secrets.token);
      status.textContent = t('Token shown — it will hide automatically in 30 seconds.', '已显示令牌，将在 30 秒后自动重新隐藏。');
    } catch (e) {
      if (active) status.textContent = e.message;
    }
  });

  openAppBtn?.addEventListener('click', async () => {
    if (!active) return;
    try {
      const secrets = await ensureSetupSecrets();
      if (!secrets || !secrets.setupUri || !secrets.setupUri.startsWith('porta://profile?')) {
        status.textContent = t('Setup URI is unavailable for this account.', '当前账号暂不支持一键配置链接。');
        return;
      }
      status.textContent = t('Opening Porta app… If nothing happens, use "Copy setup".', '正在拉起 Porta 客户端… 若未弹出，请点击「复制配置链接」。');
      window.location.href = secrets.setupUri;
    } catch (e) {
      if (active) status.textContent = e.message;
    }
  });

  copyUriBtn?.addEventListener('click', () => {
    copyAsyncText(async () => {
      const secrets = await ensureSetupSecrets();
      return secrets?.setupUri || '';
    }, t('Setup link', '配置链接'));
  });

  copyCliBtn?.addEventListener('click', () => {
    copyAsyncText(async () => {
      const secrets = await ensureSetupSecrets();
      if (!secrets) return '';
      const shQuote = s => "'" + String(s).replace(/'/g, "'\"'\"'") + "'";
      const psQuote = s => "'" + String(s).replace(/'/g, "''") + "'";
      // porta-client intentionally rejects --token on the CLI (process-table leak);
      // prefer PORTA_PROFILE (which also supports --profile-manifest-only & fleet options),
      // falling back to PORTA_TOKEN + --server. Windows packages the CLI as porta-cli.exe.
      if (secrets.setupUri && secrets.setupUri.startsWith('porta://profile?')) {
        return clientOs === 'windows'
          ? '$env:PORTA_PROFILE=' + psQuote(secrets.setupUri) + '; .\\porta-cli.exe'
          : 'PORTA_PROFILE=' + shQuote(secrets.setupUri) + ' sudo --preserve-env=PORTA_PROFILE porta-client';
      }
      if (!secrets.server || !secrets.token) return '';
      return clientOs === 'windows'
        ? '$env:PORTA_TOKEN=' + psQuote(secrets.token) + '; .\\porta-cli.exe --server ' + psQuote(secrets.server)
        : 'PORTA_TOKEN=' + shQuote(secrets.token) + ' sudo --preserve-env=PORTA_TOKEN porta-client --server ' + shQuote(secrets.server);
    }, t('CLI command', 'CLI 启动命令'));
  });

  addEventListener('pagehide', () => {
    active = false;
    cachedSetup = null;
    maskTokenField();
    clearTimeout(fallbackHideTimer);
    if (fallbackCopyEl) { fallbackCopyEl.value = ''; fallbackCopyEl.hidden = true; }
    if (server) { server.value = ''; server.defaultValue = ''; server.removeAttribute('value'); }
    const qr = document.getElementById('setup-qr');
    if (qr) { qr.removeAttribute('src'); qr.hidden = true; }
    root.querySelectorAll('button').forEach(button => { button.disabled = true; });
    if (status) status.textContent = '';
  });
  addEventListener('pageshow', event => { if (event.persisted) location.reload(); });

  renderOsSteps();

  // --- 3. Enhanced Account & Enrolled Devices self-service panel ---
  const acctSection = document.getElementById('client-account');
  if (!acctSection) return;
  const acctMeta = document.getElementById('account-meta');
  const quotaWrap = document.getElementById('account-quota-wrap');
  const quotaFill = document.getElementById('account-quota-fill');
  const devList = document.getElementById('account-devices');
  const acctStatus = document.getElementById('account-status');
  const acctRefresh = document.getElementById('account-refresh');
  const confirmDlg = document.getElementById('portal-confirm-dialog');
  const confirmMsg = document.getElementById('portal-confirm-message');
  const confirmCancel = document.getElementById('portal-confirm-cancel');
  const confirmOk = document.getElementById('portal-confirm-ok');

  let lastAccount = null;

  function fmtBytes(n) {
    if (!n || n <= 0) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let v = Number(n), i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }

  function fmtRelative(iso) {
    if (!iso) return '';
    const sec = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (Number.isNaN(sec)) return '';
    if (sec < 60) return t('just now', '刚刚');
    if (sec < 3600) return Math.floor(sec / 60) + t('m ago', ' 分钟前');
    if (sec < 86400) return Math.floor(sec / 3600) + t('h ago', ' 小时前');
    return Math.floor(sec / 86400) + t('d ago', ' 天前');
  }

  function askForget(label) {
    return new Promise(resolve => {
      if (!confirmDlg || typeof confirmDlg.showModal !== 'function') { resolve(false); return; }
      confirmMsg.textContent = t(
        'Remove "' + label + '" from your account? Active sessions for this device will disconnect immediately.',
        '确认从账号中移除设备「' + label + '」？该设备当前的活跃连接将立即断开。'
      );
      const cleanup = val => {
        confirmCancel.removeEventListener('click', onCancel);
        confirmOk.removeEventListener('click', onOk);
        confirmDlg.removeEventListener('cancel', onCancel);
        if (confirmDlg.open) confirmDlg.close();
        resolve(val);
      };
      const onCancel = () => cleanup(false);
      const onOk = () => cleanup(true);
      confirmCancel.addEventListener('click', onCancel);
      confirmOk.addEventListener('click', onOk);
      confirmDlg.addEventListener('cancel', onCancel);
      confirmDlg.showModal();
    });
  }

  function renderAccount(acct) {
    if (!acct || !active) return;
    acctSection.hidden = false;
    acctMeta.textContent = '';
    const addPill = (txt, cls = '') => {
      const s = document.createElement('span');
      s.className = 'acct-pill' + (cls ? ' ' + cls : '');
      s.textContent = txt;
      acctMeta.appendChild(s);
    };
    const devFull = acct.max_devices && acct.device_count >= acct.max_devices;
    addPill(t('Devices: ', '已绑定设备：') + acct.device_count + ' / ' + acct.max_devices, devFull ? 'warn' : '');
    if (acct.monthly_quota_bytes) {
      const used = acct.quota_used_bytes || 0;
      const pct = Math.min(100, Math.round((used * 100) / acct.monthly_quota_bytes));
      const lvl = pct >= 100 ? 'danger' : pct >= 80 ? 'warn' : '';
      addPill(t('Monthly quota: ', '本月流量：') + fmtBytes(used) + ' / ' + fmtBytes(acct.monthly_quota_bytes) + ' (' + pct + '%)', lvl);
      quotaWrap.hidden = false;
      quotaFill.className = 'quota-fill' + (lvl ? ' ' + lvl : '');
      quotaFill.style.width = pct + '%';
    } else {
      quotaWrap.hidden = true;
    }
    if (acct.expires_at) {
      const days = Math.ceil((Date.parse(acct.expires_at) - Date.now()) / 86400000);
      addPill(t('Expires: ', '有效期至：') + String(acct.expires_at).slice(0, 10), days <= 7 ? 'warn' : '');
    }
    if (acct.rate_limit_kbps) {
      addPill(t('Speed cap: ', '限速：') + (acct.rate_limit_kbps / 1000) + ' Mbit/s');
    }

    devList.textContent = '';
    const devices = Array.isArray(acct.devices) ? acct.devices : [];
    if (!devices.length) {
      const empty = document.createElement('div');
      empty.className = 'dev-sub';
      empty.textContent = t('No devices enrolled yet.', '暂未绑定任何设备。');
      devList.appendChild(empty);
      return;
    }
    const canForget = acct.can_forget_devices !== undefined ? Boolean(acct.can_forget_devices) : !acct.read_only;
    for (const d of devices) {
      const row = document.createElement('div');
      row.className = 'dev-row';
      const info = document.createElement('div');
      info.className = 'dev-info';
      const title = document.createElement('div');
      title.className = 'dev-name';
      const nameSpan = document.createElement('span');
      nameSpan.textContent = d.name || d.id;
      title.appendChild(nameSpan);
      if (d.active_sessions) {
        const tag = document.createElement('span');
        tag.className = 'dev-online-tag';
        tag.textContent = t('Online', '在线');
        title.appendChild(tag);
      }
      const subParts = [d.id];
      if (d.transport) subParts.push(String(d.transport).toUpperCase());
      subParts.push('↑ ' + fmtBytes(d.bytes_uploaded));
      subParts.push('↓ ' + fmtBytes(d.bytes_downloaded));
      if (d.last_seen) subParts.push(t('Seen ', '活跃于 ') + fmtRelative(d.last_seen));
      const sub = document.createElement('div');
      sub.className = 'dev-sub';
      sub.textContent = subParts.join(' · ');
      info.appendChild(title);
      info.appendChild(sub);
      row.appendChild(info);
      if (canForget) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'dev-forget';
        btn.textContent = t('Forget', '移除');
        btn.addEventListener('click', async () => {
          const ok = await askForget(d.name || d.id);
          if (!ok || !active) return;
          btn.disabled = true;
          try {
            const del = await fetch('/portal/api/devices/' + encodeURIComponent(d.id), {
              method: 'DELETE',
              credentials: 'same-origin',
            });
            const payload = await del.json().catch(() => ({}));
            if (!del.ok) {
              acctStatus.textContent = payload.error || t('Could not remove device.', '无法移除设备。');
              btn.disabled = false;
              return;
            }
            acctStatus.textContent = t('Device removed.', '设备已移除。');
            await loadAccount();
          } catch {
            acctStatus.textContent = t('Could not reach gateway.', '无法连接到网关。');
            btn.disabled = false;
          }
        });
        row.appendChild(btn);
      }
      devList.appendChild(row);
    }
  }

  async function loadAccount() {
    if (acctRefresh) acctRefresh.disabled = true;
    try {
      const resp = await fetch('/portal/api/account', { credentials: 'same-origin', cache: 'no-store' });
      if (!resp.ok) return;
      lastAccount = await resp.json();
      renderAccount(lastAccount);
    } catch {} finally {
      if (acctRefresh) acctRefresh.disabled = false;
    }
  }

  acctRefresh?.addEventListener('click', () => {
    acctStatus.textContent = '';
    loadAccount();
  });

  PW.onChange(() => {
    syncSmartDownloadLabels();
    renderOsSteps();
    if (token && token.type === 'password' && reveal) {
      reveal.textContent = t('Reveal token (30s)', '显示令牌（30 秒）');
    } else if (token && token.type === 'text' && reveal) {
      reveal.textContent = t('Hide token', '隐藏令牌');
    }
    if (lastAccount) renderAccount(lastAccount);
  });

  loadAccount();
})();