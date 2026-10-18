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

  const links = [['/dashboard', 'Start']];
  if (me.permissions.includes('documents.read')) links.push(['/documents', 'Dokumenty']);
  if (me.permissions.includes('users.view')) links.push(['/admin', 'Administracja']);
  links.push(['/change-password', 'Zmiana hasła']);
  renderHeader(me, links);
  return me;
}

function renderHeader(me, links) {
  const header = document.getElementById('header');
  if (!header) return;
  header.className = 'topbar';
  header.innerHTML =
    `<a class="brand" href="/dashboard">CYB<span>/</span>01</a>` +
    `<nav>${links
      .map(([href, label]) => `<a href="${href}"${location.pathname === href ? ' class="active"' : ''}>${label}</a>`)
      .join('')}</nav>` +
    `<div class="who"><span><b>${esc(me.login)}</b> · ${esc(me.role)}</span>` +
    `<button class="ghost" id="logoutBtn">Wyloguj</button></div>`;
  document.getElementById('logoutBtn').onclick = logout;
}

// Po przekroczeniu czasu bezczynności pytamy serwer – ten unieważnia sesję i zwraca 401.
function startIdleWatch() {
  setInterval(() => {
    if (sessionTimeoutMs && Date.now() - lastActivity > sessionTimeoutMs + 1000) {
      api('GET', '/api/me').catch(() => {});
    }
  }, 5000);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

function fmtDate(ms) {
  return ms ? new Date(ms).toLocaleString('pl-PL') : '–';
}
