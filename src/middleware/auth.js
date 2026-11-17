// Uwierzytelnianie sesji, wygasanie po bezczynności i autoryzacja (RBAC).
// Wszystkie sprawdzenia wykonywane są po stronie serwera.
const path = require('node:path');
const { db, getSettings, getUserPermissions } = require('../db');
const { logEvent } = require('../security/events');

const PAGE_403 = path.join(__dirname, '..', '..', 'public', '403.html');

const isApi = (req) => req.originalUrl.startsWith('/api/');

// Ładuje zalogowanego użytkownika do req.user; unieważnia sesję po bezczynności.
function loadUser(req, res, next) {
  const sess = req.session;
  if (!sess.userId) return next();

  const { sessionTimeoutMinutes } = getSettings();
  const now = Date.now();
  if (now - sess.lastActivity > sessionTimeoutMinutes * 60 * 1000) {
    const login = db.prepare('SELECT login FROM users WHERE id = ?').get(sess.userId)?.login;
    logEvent('session_expired', { user: login, ip: req.ip, details: `brak aktywności przez ponad ${sessionTimeoutMinutes} min` });
    // regenerate = zniszczenie starej sesji w magazynie + nowa, pusta sesja dla tego żądania
    return sess.regenerate(() => {
      req.sessionExpired = true;
      next();
    });
  }

  const user = db
    .prepare(
      `SELECT u.id, u.login, u.full_name, u.role_id, u.is_blocked, r.name AS role
       FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ?`
    )
    .get(sess.userId);

  // Konto usunięte lub zablokowane w trakcie sesji – sesja przestaje być ważna.
  if (!user || user.is_blocked) {
    return sess.regenerate(() => next());
  }

  sess.lastActivity = now;
  req.user = {
    id: user.id,
    login: user.login,
    fullName: user.full_name,
    role: user.role,
    permissions: getUserPermissions(user.role_id),
  };
  next();
}

function requireAuth(req, res, next) {
  if (req.user) return next();
  if (isApi(req)) {
    return res.status(401).json({
      error: req.sessionExpired ? 'Sesja wygasła z powodu bezczynności.' : 'Wymagane zalogowanie.',
      expired: !!req.sessionExpired,
    });
  }
  return res.redirect(req.sessionExpired ? '/login?expired=1' : '/login');
}

// Dopóki użytkownik nie zmieni hasła jednorazowego / wygasłego, ma dostęp tylko do zmiany hasła.
function requirePasswordChanged(req, res, next) {
  if (!req.session.mustChangePassword) return next();
  if (isApi(req)) {
    return res.status(403).json({ error: 'Wymagana zmiana hasła.', mustChangePassword: true });
  }
  return res.redirect('/change-password');
}

function forbidden(req, res, permission) {
  logEvent('access_denied', { user: req.user?.login, ip: req.ip, details: `${req.method} ${req.originalUrl} – brak uprawnienia ${permission}` });
  if (isApi(req)) return res.status(403).json({ error: 'Brak uprawnień (403 Forbidden).' });
  return res.status(403).sendFile(PAGE_403);
}

function requirePermission(permission) {
  return (req, res, next) => {
    if (req.user && req.user.permissions.includes(permission)) return next();
    return forbidden(req, res, permission);
  };
}

// Zestaw dla chronionych zasobów: zalogowany + hasło zmienione (+ opcjonalnie uprawnienie).
function protect(permission) {
  const chain = [requireAuth, requirePasswordChanged];
  if (permission) chain.push(requirePermission(permission));
  return chain;
}

module.exports = { loadUser, requireAuth, requirePasswordChanged, requirePermission, protect };
