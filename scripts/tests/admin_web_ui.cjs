const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function makeNode(id = '') {
  const classes = new Set();
  const attrs = {};
  const listeners = {};
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    type: 'text',
    hidden: false,
    disabled: false,
    checked: false,
    indeterminate: false,
    open: false,
    dataset: {},
    style: { top: '' },
    listeners,
    attrs,
    classList: {
      add(n) { classes.add(n); },
      remove(n) { classes.delete(n); },
      contains(n) { return classes.has(n); },
      toggle(n, force) {
        if (force === undefined) {
          if (classes.has(n)) classes.delete(n);
          else classes.add(n);
        } else if (force) classes.add(n);
        else classes.delete(n);
      },
    },
    addEventListener(name, cb) { (listeners[name] ||= []).push(cb); },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k] ?? null; },
    removeAttribute(k) { delete attrs[k]; },
    showModal() { this.open = true; },
    close() { this.open = false; (listeners.close || []).forEach(fn => fn()); },
    focus() {},
    select() { this.selected = true; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    closest() { return null; },
    fire(name, ev = {}) { (listeners[name] || []).forEach(fn => fn(ev)); },
  };
}

async function testWebPrefs(assetsDir) {
  const src = fs.readFileSync(path.join(assetsDir, 'web-prefs.js'), 'utf8');
  const storage = new Map();
  const langBtn = makeNode('lang-btn');
  const themeBtn = makeNode('theme-btn');
  const pwInput = makeNode('password');
  pwInput.type = 'password';
  const pwBtn = makeNode('pw-btn');
  pwBtn.setAttribute('data-pw-toggle', 'password');
  const totpWrap = makeNode('totp-field-wrap');
  totpWrap.hidden = true;
  const totpBtn = makeNode('totp-btn');
  totpBtn.setAttribute('data-totp-toggle', 'totp-field-wrap');
  const heading = makeNode('h1');
  heading.setAttribute('data-i18n-en', 'Get access.');
  heading.setAttribute('data-i18n-zh', '获取客户端与配置');
  const errEl = makeNode('err');
  errEl.textContent = 'Invalid authenticator code';

  const docEl = { dataset: {}, style: {}, lang: 'en' };
  const doc = {
    readyState: 'complete',
    documentElement: docEl,
    getElementById(id) {
      return { password: pwInput, 'totp-field-wrap': totpWrap }[id] || null;
    },
    querySelector(sel) {
      if (sel === '.error') return errEl;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === '[data-lang-toggle]') return [langBtn];
      if (sel === '[data-theme-toggle]') return [themeBtn];
      if (sel === '[data-pw-toggle]') return [pwBtn];
      if (sel === '[data-totp-toggle]') return [totpBtn];
      if (sel === '[data-i18n-en]') return [heading];
      return [];
    },
    addEventListener() {},
  };
  const win = {
    matchMedia: () => ({ matches: true }),
  };
  const ctx = vm.createContext({
    window: win,
    document: doc,
    navigator: { language: 'zh-CN' },
    localStorage: {
      getItem: k => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
    },
  });
  vm.runInContext(src, ctx);

  // Auto-detects Simplified Chinese and dark color scheme on first visit.
  assert.equal(win.PortaWeb.lang, 'zh');
  assert.equal(win.PortaWeb.theme, 'dark');
  assert.equal(docEl.lang, 'zh-CN');
  assert.equal(docEl.dataset.theme, 'dark');
  assert.equal(heading.textContent, '获取客户端与配置');
  // Auto-expands collapsible 2FA field when server returned a 2FA error.
  assert.equal(totpWrap.hidden, false);
  assert.equal(totpBtn.hidden, true);
  // Password eye toggle switches type & aria-pressed.
  pwBtn.fire('click');
  assert.equal(pwInput.type, 'text');
  assert.equal(pwBtn.attrs['aria-pressed'], 'true');
  // Language & theme toggles persist to localStorage and update DOM.
  langBtn.fire('click');
  themeBtn.fire('click');
  assert.equal(win.PortaWeb.lang, 'en');
  assert.equal(win.PortaWeb.theme, 'light');
  assert.equal(heading.textContent, 'Get access.');
  assert.equal(storage.get('porta_web_lang'), 'en');
  assert.equal(storage.get('porta_web_theme'), 'light');
}

async function testAdminJs(assetsDir) {
  const src = fs.readFileSync(path.join(assetsDir, 'admin.js'), 'utf8');
  const nodes = new Map();
  function node(id) {
    if (!nodes.has(id)) nodes.set(id, makeNode(id));
    return nodes.get(id);
  }
  const navAdmins = makeNode('nav-admins');
  navAdmins.dataset.view = 'admins';
  const navAudit = makeNode('nav-audit');
  navAudit.dataset.view = 'audit';
  const navAnalytics = makeNode('nav-analytics');
  navAnalytics.dataset.view = 'analytics';
  const sideNav = makeNode('side-nav');
  const toolbarFilters = makeNode('toolbar-filters');
  const docListeners = {};

  let gatewayFail = false;
  let expireSession = false;
  let role = 'replica';
  const fetchCalls = [];

  const jsonResp = (obj, status = 200) => ({
    status,
    ok: status >= 200 && status < 300,
    headers: { get: k => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
    async json() { return obj; },
  });
  const htmlDecoyResp = () => ({
    status: 200,
    ok: true,
    headers: { get: k => (k.toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : null) },
    async json() { throw new SyntaxError('HTML'); },
  });

  const win = {
    scrollY: 0,
    scrollTo() {},
    PortaWeb: { lang: 'en', t: en => en, onChange() {} },
  };
  let pollFn = null;
  const ctx = vm.createContext({
    window: win,
    location: { protocol: 'https:', origin: 'https://porta.test' },
    navigator: { clipboard: { async writeText() {} } },
    URL,
    URLSearchParams,
    AbortController,
    Blob: class {},
    setInterval(fn) { pollFn = fn; return 1; },
    clearInterval() {},
    setTimeout() { return 1; },
    clearTimeout() {},
    addEventListener() {},
    document: {
      body: makeNode('body'),
      getElementById: node,
      querySelector(sel) {
        if (sel === '[data-view=admins]') return navAdmins;
        if (sel === '[data-view=audit]') return navAudit;
        if (sel === '.side-nav') return sideNav;
        if (sel === '.toolbar .filters') return toolbarFilters;
        return null;
      },
      querySelectorAll() { return []; },
      addEventListener(name, cb) { (docListeners[name] ||= []).push(cb); },
      createElement: () => makeNode('dyn'),
    },
    fetch: async (route, opts = {}) => {
      fetchCalls.push({ route, opts });
      if (expireSession) return htmlDecoyResp();
      if (route === '/api/me') {
        return jsonResp({ kind: 'admin', id: 'a1', name: 'alice', role: 'owner', totp: true, admins: true, audit: true });
      }
      if (route === '/api/clients') {
        return jsonResp({
          clients: [{
            id: 'c1', name: 'Alice', enabled: true, status: 'active',
            active_sessions: 1, connections_total: 4, device_count: 1, max_devices: 5,
            bytes_uploaded: 1000, bytes_downloaded: 4000, devices: [],
          }],
        });
      }
      if (route === '/api/gateway') {
        if (gatewayFail) throw new Error('transient network error');
        return jsonResp({
          version: '0.1.87',
          federation: role === 'replica'
            ? { role: 'replica', connected: true, primary: 'https://porta-sg.i-csu.org' }
            : { role: 'primary' },
        });
      }
      if (route === '/api/audit?limit=300') {
        return jsonResp({
          events: [
            { time: '2026-12-15T00:00:00Z', actor: { kind: 'admin', name: 'alice' }, action: 'POST /api/clients', target: 'c1', outcome: 'ok', address: '198.51.100.1' },
            { time: '2026-12-15T00:01:00Z', actor: { kind: 'token' }, action: 'admin.sign_in', target: '', outcome: 'ok', address: '198.51.100.2' },
          ],
        });
      }
      if (route === '/api/analytics') {
        return jsonResp({
          uptime_seconds: 3600, active_tunnels: 2,
          connections_by_transport: { h3: 8, h2: 2, ws: 0, proxy: 0 },
          disconnect_reasons: { closed: 3 }, auth_denials: { quota_exceeded: 1 },
          dns_total: 100, dns_blocked: 12, dns_blocklist_domains: 45,
          http_requests_total: 50, http_5xx_total: 0,
          resident_memory_bytes: 22000000, open_fds: 24,
          hourly: Array.from({ length: 24 }, (_, i) => ({ label: String(i).padStart(2, '0') + ':00', uploaded_bytes: 1024, downloaded_bytes: 2048, peak_active_tunnels: 2 })),
          top_clients: [{ id: 'c1', name: 'Alice', active_sessions: 1, bytes_uploaded: 1000, bytes_downloaded: 4000, total_bytes: 5000 }],
        });
      }
      if (route === '/api/security') {
        return jsonResp({
          audit_enabled: true,
          audit_chain: { valid: true, verified_events: 12, latest_hash: 'abcdef1234567890' },
          abuse: { tracked_entries: 3, actively_throttled: 0 },
          admin_count: 2, totp_admin_count: 2, total_clients: 1, hardware_enforced_clients: 1,
          tls_cert_days_remaining: 45, alert_webhook_configured: true,
        });
      }
      return jsonResp({});
    },
  });

  vm.runInContext(src, ctx);
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));

  // 1. On a replica node, mutating hero buttons stay hidden & Open Primary Console link renders.
  assert.equal(node('new-client-btn').hidden, true);
  assert.equal(node('batch-create-btn').hidden, true);
  assert.match(node('federation-status').innerHTML, /Open Primary Console/);
  assert.match(node('clients').innerHTML, /Alice/);

  // 2. Transient /api/gateway failure must NOT flip replica back to writable.
  gatewayFail = true;
  await pollFn();
  await new Promise(r => setImmediate(r));
  assert.equal(node('new-client-btn').hidden, true);
  assert.equal(node('batch-create-btn').hidden, true);
  gatewayFail = false;

  // 3. Analytics & Security views render SVG chart and hash-chain integrity cleanly.
  sideNav.fire('click', { target: { closest: () => navAnalytics } });
  await new Promise(r => setImmediate(r));
  assert.match(node('analytics-chart').innerHTML, /<svg class="chart-svg"/);
  assert.match(node('analytics-transports').innerHTML, /HTTP\/3 MASQUE/);

  sideNav.fire('click', { target: { closest: () => navAudit } });
  await new Promise(r => setImmediate(r));
  assert.match(node('security-posture').innerHTML, /Intact \(12\)/);
  // Audit category "admin" MUST match "POST /api/clients" and exclude "admin.sign_in".
  node('audit-category').value = 'admin';
  node('audit-category').fire('change');
  assert.match(node('audit').innerHTML, /POST \/api\/clients/);
  assert.doesNotMatch(node('audit').innerHTML, /admin\.sign_in/);

  // 4. Expired session returning 200 OK HTML decoy triggers #session-banner WITHOUT wiping clients.
  expireSession = true;
  await pollFn();
  await new Promise(r => setImmediate(r));
  assert.equal(node('session-banner').hidden, false);
  assert.match(node('session-banner').innerHTML, /Session expired/);
  assert.match(node('clients').innerHTML, /Alice/);
}

module.exports = async function main(assetsDir) {
  await testWebPrefs(assetsDir);
  await testAdminJs(assetsDir);
  console.log('Web preferences (i18n/theme/2FA) and Admin UI (replica lock, audit filters, analytics, security & session expiry) VM regressions passed.');
};

if (require.main === module) {
  module.exports(process.argv[2] || path.resolve(__dirname, '../../rust/porta-server/assets'))
    .catch(err => { console.error(err); process.exitCode = 1; });
}
