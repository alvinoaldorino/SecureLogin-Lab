'use strict';

document.addEventListener('DOMContentLoaded', () => {
  // Accessible password visibility toggle without inline onclick handlers (strict CSP)
  document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
    const targetId = btn.getAttribute('data-toggle-password');
    const input = targetId ? document.getElementById(targetId) : null;
    if (!input) return;

    btn.addEventListener('click', () => {
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.setAttribute('aria-pressed', showing ? 'false' : 'true');
      btn.textContent = showing ? 'Tampilkan' : 'Sembunyikan';
    });
  });

  // Sync aria-invalid with :user-invalid without premature validation on load
  const syncAria = (el) => {
    if (!el.matches?.('input, textarea')) return;
    const invalid = el.matches(':user-invalid');
    el.setAttribute('aria-invalid', invalid ? 'true' : 'false');
  };

  document.querySelectorAll('input, textarea').forEach((el) => {
    el.setAttribute('aria-invalid', 'false');
  });

  document.addEventListener('blur', (e) => syncAria(e.target), true);
  document.addEventListener('input', (e) => {
    if (e.target.getAttribute?.('aria-invalid') === 'true') {
      syncAria(e.target);
    }
  });
  document.addEventListener('invalid', (e) => syncAria(e.target), true);
});
