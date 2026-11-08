// Panel administratora: zarządzanie użytkownikami.
const express = require('express');
const { db } = require('../db');
const { hashPassword, generateOneTimePassword, OTP_VALIDITY_MS } = require('../security/passwords');
const { protect } = require('../middleware/auth');
const guard = require('../security/loginGuard');
const { logEvent } = require('../security/events');

const router = express.Router();

// Konto-pułapka jest tylko do odczytu – nie da się go edytować, resetować ani usunąć.
// Sprawdzane tylko dla uprawnionych – pozostali dostają 403 z protect(), bez informacji o pułapce.
router.param('id', (req, res, next, id) => {
  if (!req.user || !req.user.permissions.includes('users.manage')) return next();
  const user = db.prepare('SELECT is_honeytoken FROM users WHERE id = ?').get(Number(id));
  if (user && user.is_honeytoken) return res.status(400).json({ error: 'Konta-pułapki (honeytoken) nie można modyfikować.' });
  next();
});

const LOGIN_RE = /^[A-Za-z0-9._-]{3,32}$/;

function findUser(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(Number(id));
}

// Rola Administrator jest zarezerwowana dla stałego konta ADMIN.
function assignableRole(roleId) {
  const role = db.prepare('SELECT * FROM roles WHERE id = ?').get(Number(roleId));
  return role && role.name !== 'Administrator' ? role : null;
}

function validateFullName(fullName) {
  return typeof fullName === 'string' && fullName.trim().length >= 1 && fullName.trim().length <= 100;
}

router.get('/roles', ...protect('users.view'), (req, res) => {
  res.json(db.prepare("SELECT id, name FROM roles WHERE name <> 'Administrator' ORDER BY id").all());
});

router.get('/users', ...protect('users.view'), (req, res) => {
  const users = db
    .prepare(
      `SELECT u.id, u.login, u.full_name AS fullName, u.role_id AS roleId, r.name AS role,
              u.is_blocked AS isBlocked, u.is_system AS isSystem,
              u.must_change_password AS mustChangePassword, u.otp_expires_at AS otpExpiresAt,
              u.password_changed_at AS passwordChangedAt, u.created_at AS createdAt,
              u.is_honeytoken AS isHoneytoken,
              CASE WHEN l.locked_until > ? THEN l.locked_until END AS lockedUntil
       FROM users u JOIN roles r ON r.id = u.role_id
       LEFT JOIN account_lockouts l ON l.login = lower(u.login)
       ORDER BY u.id`
    )
    .all(Date.now());
  res.json(users);
});

// Zdjęcie blokady po przekroczeniu limitu błędnych logowań.
router.post('/users/:id/unlock', ...protect('users.manage'), (req, res) => {
  const user = findUser(req.params.id);
  if (!user) return res.status(404).json({ error: 'Nie znaleziono użytkownika.' });
  guard.resetAccount(user.login);
  logEvent('account_unlocked', { ip: req.ip, login: user.login, details: `przez ${req.user.login}` });
  res.json({ ok: true });
});

// Dodanie użytkownika – konto dostaje hasło jednorazowe (ważne 24 h).
router.post('/users', ...protect('users.manage'), async (req, res) => {
  const { login, fullName, roleId } = req.body ?? {};
  if (typeof login !== 'string' || !LOGIN_RE.test(login)) {
    return res.status(400).json({ error: 'Login: 3–32 znaki (litery, cyfry, . _ -).' });
  }
  if (!validateFullName(fullName)) return res.status(400).json({ error: 'Podaj imię i nazwisko.' });
  const role = assignableRole(roleId);
  if (!role) return res.status(400).json({ error: 'Nieprawidłowa rola.' });
  if (db.prepare('SELECT 1 FROM users WHERE login = ?').get(login)) {
    return res.status(409).json({ error: 'Taki login już istnieje.' });
  }

  const otp = generateOneTimePassword();
  const now = Date.now();
  db.prepare(
    `INSERT INTO users (login, full_name, password_hash, role_id, must_change_password,
                        otp_expires_at, password_changed_at, created_at)
     VALUES (?, ?, ?, ?, 1, ?, ?, ?)`
  ).run(login, fullName.trim(), await hashPassword(otp), role.id, now + OTP_VALIDITY_MS, now, now);

  res.status(201).json({ ok: true, oneTimePassword: otp, expiresAt: now + OTP_VALIDITY_MS });
});

// Edycja: imię i nazwisko, rola.
router.put('/users/:id', ...protect('users.manage'), (req, res) => {
  const user = findUser(req.params.id);
  if (!user) return res.status(404).json({ error: 'Nie znaleziono użytkownika.' });
  const { fullName, roleId } = req.body ?? {};
  if (!validateFullName(fullName)) return res.status(400).json({ error: 'Podaj imię i nazwisko.' });

  let newRoleId = user.role_id;
  if (!user.is_system) {
    const role = assignableRole(roleId);
    if (!role) return res.status(400).json({ error: 'Nieprawidłowa rola.' });
    newRoleId = role.id;
  }
  db.prepare('UPDATE users SET full_name = ?, role_id = ? WHERE id = ?').run(fullName.trim(), newRoleId, user.id);
  res.json({ ok: true });
});

router.post('/users/:id/block', ...protect('users.manage'), (req, res) => {
  const user = findUser(req.params.id);
  if (!user) return res.status(404).json({ error: 'Nie znaleziono użytkownika.' });
  if (user.is_system) return res.status(400).json({ error: 'Konta ADMIN nie można zablokować.' });
  const blocked = req.body?.blocked ? 1 : 0;
  db.prepare('UPDATE users SET is_blocked = ? WHERE id = ?').run(blocked, user.id);
  res.json({ ok: true });
});

// Reset hasła – nowe hasło jednorazowe, wymuszona zmiana przy następnym logowaniu.
router.post('/users/:id/reset-password', ...protect('users.manage'), async (req, res) => {
  const user = findUser(req.params.id);
  if (!user) return res.status(404).json({ error: 'Nie znaleziono użytkownika.' });
  const otp = generateOneTimePassword();
  const now = Date.now();
  db.prepare(
    'UPDATE users SET password_hash = ?, must_change_password = 1, otp_expires_at = ?, password_changed_at = ? WHERE id = ?'
  ).run(await hashPassword(otp), now + OTP_VALIDITY_MS, now, user.id);
  res.json({ ok: true, oneTimePassword: otp, expiresAt: now + OTP_VALIDITY_MS });
});

router.delete('/users/:id', ...protect('users.manage'), (req, res) => {
  const user = findUser(req.params.id);
  if (!user) return res.status(404).json({ error: 'Nie znaleziono użytkownika.' });
  if (user.is_system) return res.status(400).json({ error: 'Konta ADMIN nie można usunąć.' });
  db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
  res.json({ ok: true });
});

module.exports = router;
