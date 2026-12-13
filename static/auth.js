(function () {
  const I18N = window.SafeBoxI18n;
  const T = (k, v) => (I18N ? I18N.t(k, v) : k);
  const input = document.getElementById('authTokenInput');
  const btn = document.getElementById('btnAuthSubmit');
  const errBox = document.getElementById('authErr');
  const langBtn = document.getElementById('btnLang');

  if (I18N) {
    I18N.applyDom();
    document.title = T('auth.page_title');
    I18N.onChange(() => {
      document.title = T('auth.page_title');
    });
    if (langBtn) langBtn.addEventListener('click', () => I18N.toggle());
  }

  async function submitToken() {
    const token = (input.value || '').trim();
    if (!token) {
      errBox.textContent = T('auth.err_empty');
      errBox.classList.remove('hidden');
      return;
    }
    errBox.classList.add('hidden');
    try {
      const r = await fetch('/api/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      if (!r.ok) {
        let d = null;
        try { d = await r.json(); } catch (_) {}
        throw new Error((d && d.detail) || ('HTTP ' + r.status));
      }
      window.location.replace('/');
    } catch (e) {
      errBox.textContent = e.message || T('auth.err_fail');
      errBox.classList.remove('hidden');
    }
  }

  btn.addEventListener('click', submitToken);
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter') submitToken();
  });
})();
