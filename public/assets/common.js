// Wspólne funkcje frontendu. UWAGA: ukrywanie elementów interfejsu to tylko wygoda –
// faktyczna autoryzacja odbywa się na serwerze.

let lastActivity = Date.now();
let sessionTimeoutMs = null;

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  lastActivity = Date.now();
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && url !== '/api/login') {
    location.href = data.expired ? '/login?expired=1' : '/login';
    throw new Error('unauthorized');
  }
  if (res.status === 403 && data.mustChangePassword) {
    location.href = '/change-password';
    throw new Error('must change password');
  }
  return { ok: res.ok, status: res.status, data };
}

async function logout() {
  await api('POST', '/api/logout');
  location.href = '/login';
}

// Pobiera dane zalogowanego użytkownika, rysuje nagłówek i uruchamia licznik bezczynności.
async function initPage() {
  const { data: me } = await api('GET', '/api/me');
  sessionTimeoutMs = me.sessionTimeoutMinutes * 60 * 1000;
  startIdleWatch();

  const links = [['/dashboard', 'Start', 'home']];
  if (me.permissions.includes('documents.read')) links.push(['/documents', 'Dokumenty', 'file']);
  if (me.permissions.includes('users.view')) links.push(['/admin', 'Administracja', 'users']);
  if (me.permissions.includes('events.view')) links.push(['/events', 'Dziennik zdarzeń', 'shield']);
  links.push('Konto', ['/account', 'Moje konto', 'user'], ['/change-password', 'Zmiana hasła', 'key']);
  renderHeader(me, links);
  return me;
}

// Czytelne opisy uprawnień (kody pochodzą z tabeli permissions na serwerze).
const PERMISSION_GROUPS = [
  { title: 'Użytkownicy', icon: 'users', items: [
    { code: 'users.view', label: 'Podgląd użytkowników', desc: 'Lista kont, ról i statusów' },
    { code: 'users.manage', label: 'Zarządzanie użytkownikami', desc: 'Dodawanie, edycja, blokowanie, usuwanie, reset hasła' },
  ] },
  { title: 'Bezpieczeństwo', icon: 'shield', items: [
    { code: 'settings.view', label: 'Podgląd ustawień', desc: 'Polityka haseł i czas sesji' },
    { code: 'settings.manage', label: 'Zmiana ustawień', desc: 'Edycja polityki haseł i czasu sesji' },
  ] },
  { title: 'Dokumenty', icon: 'file', items: [
    { code: 'documents.read', label: 'Odczyt dokumentów', desc: 'Przeglądanie listy i treści' },
    { code: 'documents.write', label: 'Edycja dokumentów', desc: 'Tworzenie, zmiana i usuwanie' },
  ] },
];

// Ikony w stylu Lucide (licencja ISC), rysowane obrysem w kolorze tekstu.
const ICONS = {
  home: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M16 13H8M16 17H8M10 9H8"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
  key: '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5M21 12H9"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  arrow: '<path d="M5 12h14M12 5l7 7-7 7"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M20 21a8 8 0 0 0-16 0"/>',
  shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
};

function icon(name) {
  return `<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;
}

function renderHeader(me, links) {
  const header = document.getElementById('header');
  if (!header) return;
  header.className = 'sidebar';
  header.innerHTML =
    `<div class="sb-top"><a class="brand" href="/dashboard"><span class="logo">${brandLogo()}</span>${esc(BRAND.name)}</a>` +
    `<button class="icon-btn sb-toggle" id="sbToggle" aria-label="Menu" aria-expanded="false">${icon('menu')}</button></div>` +
    `<div class="sb-body">` +
    (links.length ? `<nav class="sb-nav"><p class="sb-label">Menu</p>${links
      .map((l) => typeof l === 'string' ? `<p class="sb-label">${l}</p>` :
        `<a href="${l[0]}"${location.pathname === l[0] ? ' class="active"' : ''}>${icon(l[2])}${l[1]}</a>`)
      .join('')}</nav>` : '') +
    `<div class="sb-user"><span class="avatar" aria-hidden="true">${esc(initials(me.fullName || me.login))}</span>` +
    `<div><b>${esc(me.fullName || me.login)}</b><small>${esc(me.role)}</small></div>` +
    `<button class="icon-btn" id="logoutBtn" title="Wyloguj" aria-label="Wyloguj">${icon('logout')}</button></div>` +
    `</div>`;
  document.getElementById('logoutBtn').onclick = logout;
  const toggle = document.getElementById('sbToggle');
  toggle.onclick = () => toggle.setAttribute('aria-expanded', header.classList.toggle('open'));
}

// Po przekroczeniu czasu bezczynności pytamy serwer – ten unieważnia sesję i zwraca 401.
function startIdleWatch() {
  setInterval(() => {
    if (sessionTimeoutMs && Date.now() - lastActivity > sessionTimeoutMs + 1000) {
      api('GET', '/api/me').catch(() => {});
    }
  }, 5000);
}

// Okno potwierdzenia zamiast natywnego confirm(). Zwraca Promise<boolean>.
function confirmDialog(message, { okText = 'Potwierdź', danger = false } = {}) {
  return new Promise((resolve) => {
    const d = document.createElement('dialog');
    d.className = 'dialog';
    d.innerHTML = `<form method="dialog"><p>${esc(message)}</p><div class="actions">` +
      `<button value="cancel" class="ghost">Anuluj</button>` +
      `<button value="ok" class="${danger ? 'danger-solid' : 'primary'}" autofocus>${esc(okText)}</button></div></form>`;
    d.addEventListener('close', () => { resolve(d.returnValue === 'ok'); d.remove(); });
    d.addEventListener('click', (e) => { if (e.target === d) d.close('cancel'); });
    document.body.append(d);
    d.showModal();
  });
}

// --- reCAPTCHA v2 ---
// Renderuje widżet w podanym elemencie. Zwraca { token(), reset() }.
// Klucz witryny pobierany z serwera (/api/public-config).
async function setupRecaptcha(containerId) {
  const el = document.getElementById(containerId);
  const { data: cfg } = await api('GET', '/api/public-config');
  if (cfg.captchaDisabled) {
    el.innerHTML = '<p class="info">CAPTCHA wyłączona – tryb testowy (CAPTCHA_DISABLED=1).</p>';
    return { token: () => '', reset() {} };
  }
  if (!cfg.recaptchaSiteKey) {
    el.innerHTML = '<p class="error">Brak klucza reCAPTCHA – uzupełnij plik .env (patrz README).</p>';
    return { token: () => '', reset() {} };
  }
  await new Promise((resolve, reject) => {
    window.__onRecaptchaLoad = resolve;
    const s = document.createElement('script');
    s.src = 'https://www.google.com/recaptcha/api.js?onload=__onRecaptchaLoad&render=explicit&hl=pl';
    s.async = true;
    s.onerror = () => reject(new Error('Nie udało się wczytać reCAPTCHA'));
    document.head.append(s);
  }).catch((err) => { el.innerHTML = `<p class="error">${esc(err.message)}</p>`; });
  if (!window.grecaptcha) return { token: () => '', reset() {} };
  const theme = document.documentElement.dataset.theme === 'dark' ||
    (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  const id = grecaptcha.render(el, { sitekey: cfg.recaptchaSiteKey, theme });
  return { token: () => grecaptcha.getResponse(id), reset: () => grecaptcha.reset(id) };
}

// Odliczanie do podanego czasu (ms) w elemencie; po zakończeniu wywołuje onDone.
function countdown(el, until, prefix, onDone) {
  clearInterval(el._timer);
  const tick = () => {
    const left = Math.max(0, Math.ceil((until - Date.now()) / 1000));
    const mm = String(Math.floor(left / 60)).padStart(2, '0');
    const ss = String(left % 60).padStart(2, '0');
    el.textContent = `${prefix} Pozostały czas blokady: ${mm}:${ss}.`;
    if (left === 0) { clearInterval(el._timer); onDone && onDone(); }
  };
  tick();
  el._timer = setInterval(tick, 1000);
}

function initials(name) {
  return String(name).trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join('');
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function fmtDate(ms) {
  return ms ? new Date(ms).toLocaleString('pl-PL') : '–';
}
