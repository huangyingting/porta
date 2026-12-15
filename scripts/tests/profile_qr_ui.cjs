const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const elements = new Map();
const closeEvents = [];
const windowEvents = {};
const copied = [];

function element(id) {
  if (!elements.has(id)) {
    const classes = new Set();
    const attrs = {};
    const listeners = {};
    elements.set(id, {
      id,
      value: '',
      textContent: '',
      innerHTML: '',
      hidden: true,
      disabled: false,
      checked: false,
      open: false,
      dataset: {},
      listeners,
      attrs,
      style: { top: '' },
      classList: {
        add(name) { classes.add(name); },
        remove(name) { classes.delete(name); },
        contains(name) { return classes.has(name); },
        toggle(name, force) {
          if (force === undefined) {
            if (classes.has(name)) classes.delete(name);
            else classes.add(name);
          } else if (force) classes.add(name);
          else classes.delete(name);
        },
      },
      addEventListener(name, callback) { (listeners[name] ||= []).push(callback); },
      fire(name, ev = {}) { (listeners[name] || []).forEach(fn => fn(ev)); },
      showModal() { this.open = true; },
      close() {
        if (this.open) {
          this.open = false;
          closeEvents.push(() => (listeners.close || []).forEach(fn => fn()));
        }
      },
      removeAttribute(name) { delete attrs[name]; delete this[name]; },
      setAttribute(name, value) { attrs[name] = String(value); this[name] = String(value); },
      getAttribute(name) { return attrs[name] ?? null; },
      focus() { context.document.activeElement = this; },
      select() { this.selected = true; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      closest() { return null; },
    });
  }
  return elements.get(id);
}

const pending = [];
let nextToken = 'example-token-one';
const response = (body, status = 200) => ({
  status,
  ok: status >= 200 && status < 300,
  headers: { get: name => (String(name).toLowerCase() === 'content-type' ? 'application/json' : null) },
  json: async () => body,
});
const win = {
  scrollY: 173,
  scrollTo(x, y) { this.scrollY = y; },
  PortaWeb: { lang: 'en', t: en => en, onChange() {} },
};
const context = vm.createContext({
  document: {
    getElementById: element,
    querySelector: element,
    querySelectorAll: () => [],
    addEventListener() {},
    createElement: () => element('dyn'),
    body: element('body'),
  },
  location: { protocol: 'https:', origin: 'https://vpn.example.test:8443' },
  window: win,
  navigator: { clipboard: { async writeText(value) { copied.push(value); } } },
  URL, URLSearchParams, AbortController,
  Blob: class {},
  setInterval() { return 1; },
  clearInterval() {},
  setTimeout() { return 1; },
  clearTimeout() {},
  addEventListener(name, callback) { windowEvents[name] = callback; },
  fetch: async (route, options = {}) => {
    if (route === '/api/clients' && (!options.method || options.method === 'GET')) {
      return response({ clients: [] });
    }
    if (route === '/api/clients' && options.method === 'POST') {
      return response({ client: { id: 'c1', name: 'Phone', max_devices: 5 }, token: nextToken }, 201);
    }
    if (route === '/api/me') {
      return response({ kind: 'token', name: 'admin', role: 'owner', admins: true, audit: true });
    }
    if (route === '/api/gateway') {
      return response({ version: '0.1.87', federation: { role: 'standalone' } });
    }
    assert.equal(route, '/api/client-access');
    assert.equal(options.method, 'POST');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.headers['Content-Type'], 'application/json');
    return new Promise(resolve => pending.push({ resolve, options, body: JSON.parse(options.body) }));
  },
});

const adminHtmlPath = process.argv[2] || path.resolve(__dirname, '../../rust/porta-server/assets/admin.html');
const source = fs.readFileSync(adminHtmlPath, 'utf8');
const adminJs = fs.readFileSync(path.join(path.dirname(adminHtmlPath), 'admin.js'), 'utf8');
const tokenHTML = source.match(/<dialog id="token-dialog"[\s\S]*?<\/dialog>/)[0];
assert.doesNotMatch(tokenHTML, /qr-server|src="https?:/i);
assert.match(tokenHTML, /<img id="access-qr"[^>]*>/);
assert.doesNotMatch(tokenHTML, /<img id="access-qr"[^>]*\bsrc=/i);
assert.match(tokenHTML, /download="porta-download-access.png"/);
assert.match(tokenHTML, /id="access-done"/);

vm.runInContext(adminJs, context);

const flush = async () => {
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
};
const dispatchClose = () => { while (closeEvents.length) closeEvents.shift()(); };
const ready = ticket => ({
  url: context.location.origin + '/join#invite=' + ticket,
  image: 'data:image/png;base64,aW1hZ2U=',
});
const assertCleared = () => {
  assert.equal(element('access-link').value, '');
  assert.equal(element('save-access-qr').href, undefined);
  assert.equal(element('save-access-qr')['aria-disabled'], 'true');
  assert.equal(element('token-fallback').value, '');
  assert.equal(element('token-fallback-field').hidden, true);
  assert.equal(element('copy-access').disabled, true);
  assert.equal(element('copy-token-btn').disabled, true);
};
async function createClientWithToken(tok) {
  nextToken = tok;
  element('new-client-btn').fire('click');
  element('client-name').value = 'Phone';
  element('device-limit').value = '5';
  element('client-form').fire('submit', { preventDefault() {} });
  await flush();
}

(async () => {
  await flush();

  // 1. Create client -> opens token dialog, preserves body modal lock, generates invite QR.
  await createClientWithToken('example-token-one');
  assert.equal(element('client-dialog').open, false);
  assert.equal(element('token-dialog').open, true);
  dispatchClose();
  assert.equal(element('body').classList.contains('modal-open'), true, 'closing create modal must not unlock open token modal');
  assert.equal(context.document.activeElement, element('access-done'));
  assert.deepEqual(pending[0].body, { origin: context.location.origin, token: 'example-token-one' });
  pending[0].resolve(response(ready('first')));
  await flush();
  assert.equal(element('access-link').value, ready('first').url);
  assert.equal(element('save-access-qr').href, ready('first').image);
  assert.equal(element('copy-access').disabled, false);
  element('copy-access').fire('click');
  element('copy-token-btn').fire('click');
  await flush();
  assert.deepEqual(copied, [ready('first').url, 'example-token-one']);

  // 2. Back-to-back retry aborts the stale request and ignores its late resolution.
  element('retry-access').fire('click');
  element('retry-access').fire('click');
  assert.equal(pending[1].options.signal.aborted, true);
  pending[1].resolve(response(ready('stale')));
  await flush();
  assert.equal(element('access-link').value, '');
  pending[2].resolve(response(ready('second')));
  await flush();
  assert.equal(element('access-link').value, ready('second').url);

  // 3. Server error does NOT echo secret error text; clipboard failure reveals token fallback.
  element('retry-access').fire('click');
  pending[3].resolve(response({ error: 'Secret data must not be echoed into the UI' }, 500));
  await flush();
  assert.match(element('access-status').textContent, /copy the token/i);
  assert.doesNotMatch(element('access-status').textContent, /Secret data/);
  assert.equal(element('retry-access').hidden, false);
  assert.equal(element('save-access-qr').href, undefined);
  context.navigator.clipboard.writeText = async () => { throw new Error('Unavailable'); };
  element('copy-token-btn').fire('click');
  await flush();
  assert.equal(element('token-fallback').value, 'example-token-one');
  assert.equal(element('token-fallback-field').hidden, false);
  assert.equal(element('token-fallback').selected, true);

  // 4. Closing dialog aborts pending request, wipes secrets, restores scroll.
  element('retry-access').fire('click');
  element('access-done').fire('click');
  dispatchClose();
  assert.equal(pending[4].options.signal.aborted, true);
  assertCleared();
  assert.equal(element('body').classList.contains('modal-open'), false);
  assert.equal(context.window.scrollY, 173);

  // 5. All 15 malformed/phishing/cross-origin /api/client-access payloads are rejected.
  await createClientWithToken('example-token-rotated');
  dispatchClose();
  pending[5].resolve(response(ready('rotated')));
  pending[4].resolve(response(ready('stale-closed')));
  await flush();
  assert.equal(element('access-link').value, ready('rotated').url);

  const invalid = [
    {},
    { ...ready('x'), url: 'https://other.example.test/join#invite=x' },
    { ...ready('x'), url: 'http://vpn.example.test:8443/join#invite=x' },
    { ...ready('x'), url: 'https://user:pass@vpn.example.test:8443/join#invite=x' },
    { ...ready('x'), url: context.location.origin + '/access#invite=x' },
    { ...ready('x'), url: context.location.origin + '/join?token=secret#invite=x' },
    { ...ready('x'), url: context.location.origin + '/join#invite=' },
    { ...ready('x'), url: context.location.origin + '/join#invite=%20' },
    { ...ready('x'), url: context.location.origin + '/join#other=x' },
    { ...ready('x'), url: context.location.origin + '/join#invite=x&invite=y' },
    { ...ready('x'), url: context.location.origin + '/join#invite=x&extra=y' },
    { ...ready('x'), url: context.location.origin + '/join#invite=' + 'a'.repeat(4097) },
    { ...ready('x'), image: 'https://other.example.test/qr.png' },
    { ...ready('x'), image: 'data:image/svg+xml;base64,aW1hZ2U=' },
    { ...ready('x'), image: 'data:image/png;base64,' },
  ];
  for (const body of invalid) {
    element('retry-access').fire('click');
    pending.at(-1).resolve(response(body));
    await flush();
    assert.equal(element('access-link').value, '');
    assert.equal(element('save-access-qr').href, undefined);
    assert.match(element('access-status').textContent, /Access link unavailable/);
  }

  // 6. pagehide aborts pending request and clears secrets immediately.
  element('retry-access').fire('click');
  const beforeHide = pending.at(-1);
  windowEvents.pagehide();
  dispatchClose();
  assert.equal(beforeHide.options.signal.aborted, true);
  assertCleared();
  beforeHide.resolve(response(ready('stale-pagehide')));
  await flush();
  assertCleared();

  // 7. Non-HTTPS loopback skips /api/client-access; clipboard rejection after close stays cleared.
  const requests = pending.length;
  context.location.protocol = 'http:';
  await createClientWithToken('example-token-local');
  dispatchClose();
  assert.equal(pending.length, requests);
  assert.match(element('access-status').textContent, /HTTPS/);
  windowEvents.pagehide();
  dispatchClose();

  context.location.protocol = 'https:';
  await createClientWithToken('clipboard-race-token');
  dispatchClose();
  let rejectCopy;
  context.navigator.clipboard.writeText = () => new Promise((resolve, reject) => { rejectCopy = reject; });
  element('copy-token-btn').fire('click');
  element('access-done').fire('click');
  dispatchClose();
  rejectCopy(new Error('Unavailable'));
  await flush();
  assertCleared();

  console.log('Admin access QR validation (15 invalid vectors), token fallback, modal lifecycle, stale requests & clipboard races passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
