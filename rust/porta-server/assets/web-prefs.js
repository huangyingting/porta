(() => {
  const LANG_KEY = 'porta_web_lang';
  const THEME_KEY = 'porta_web_theme';
  const listeners = new Set();

  function detectLang() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved === 'zh' || saved === 'en') return saved;
    } catch {}
    const nav = (navigator.language || (navigator.languages && navigator.languages[0]) || 'en').toLowerCase();
    return nav.startsWith('zh') ? 'zh' : 'en';
  }

  function detectTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'dark' || saved === 'light') return saved;
    } catch {}
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  let lang = detectLang();
  let theme = detectTheme();

  function applyTheme() {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'dark' ? '#0f111a' : '#f5f6fa');
    document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
      btn.textContent = theme === 'dark' ? '☀' : '☾';
      btn.title = lang === 'zh'
        ? (theme === 'dark' ? '切换到浅色模式' : '切换到深色模式')
        : (theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
      btn.setAttribute('aria-label', btn.title);
    });
  }

  function applyI18n(root = document) {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    root.querySelectorAll('[data-i18n-en]').forEach(el => {
      const val = lang === 'zh' ? el.getAttribute('data-i18n-zh') : el.getAttribute('data-i18n-en');
      if (val !== null) el.textContent = val;
    });
    root.querySelectorAll('[data-i18n-ph-en]').forEach(el => {
      const val = lang === 'zh' ? el.getAttribute('data-i18n-ph-zh') : el.getAttribute('data-i18n-ph-en');
      if (val !== null) el.setAttribute('placeholder', val);
    });
    root.querySelectorAll('[data-i18n-title-en]').forEach(el => {
      const val = lang === 'zh' ? el.getAttribute('data-i18n-title-zh') : el.getAttribute('data-i18n-title-en');
      if (val !== null) el.setAttribute('title', val);
    });
    document.querySelectorAll('[data-lang-toggle]').forEach(btn => {
      btn.textContent = lang === 'zh' ? 'EN' : '中文';
      btn.title = lang === 'zh' ? 'Switch to English' : '切换到简体中文';
      btn.setAttribute('aria-label', btn.title);
    });
    applyTheme();
  }

  function emit() {
    applyI18n(document);
    listeners.forEach(fn => {
      try { fn({ lang, theme }); } catch {}
    });
  }

  function setLang(next) {
    if (next !== 'zh' && next !== 'en') return;
    lang = next;
    try { localStorage.setItem(LANG_KEY, lang); } catch {}
    emit();
  }

  function setTheme(next) {
    if (next !== 'dark' && next !== 'light') return;
    theme = next;
    try { localStorage.setItem(THEME_KEY, theme); } catch {}
    emit();
  }

  function wireControls() {
    document.querySelectorAll('[data-lang-toggle]').forEach(btn => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = '1';
      btn.addEventListener('click', () => setLang(lang === 'zh' ? 'en' : 'zh'));
    });
    document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = '1';
      btn.addEventListener('click', () => setTheme(theme === 'dark' ? 'light' : 'dark'));
    });
    document.querySelectorAll('[data-pw-toggle]').forEach(btn => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = '1';
      const targetId = btn.getAttribute('data-pw-toggle');
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      const sync = () => {
        const shown = input.type === 'text';
        btn.textContent = shown
          ? (lang === 'zh' ? '隐藏' : 'Hide')
          : (lang === 'zh' ? '显示' : 'Show');
        btn.setAttribute('aria-pressed', String(shown));
      };
      sync();
      listeners.add(sync);
      btn.addEventListener('click', () => {
        input.type = input.type === 'password' ? 'text' : 'password';
        sync();
      });
    });
    document.querySelectorAll('[data-totp-toggle]').forEach(btn => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = '1';
      const box = document.getElementById(btn.getAttribute('data-totp-toggle') || '');
      const input = box ? box.querySelector('input') : null;
      if (!box) return;
      const errText = (document.querySelector('.error')?.textContent || '').toLowerCase();
      if (errText.includes('code') || errText.includes('two-factor') || errText.includes('authenticator')) {
        box.hidden = false;
        btn.hidden = true;
      }
      btn.addEventListener('click', () => {
        box.hidden = false;
        btn.hidden = true;
        if (input) input.focus();
      });
    });
  }

  window.PortaWeb = {
    get lang() { return lang; },
    get theme() { return theme; },
    t(en, zh) { return lang === 'zh' ? zh : en; },
    setLang,
    setTheme,
    applyI18n,
    onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); },
  };

  applyTheme();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      wireControls();
      applyI18n(document);
    });
  } else {
    wireControls();
    applyI18n(document);
  }
})();
