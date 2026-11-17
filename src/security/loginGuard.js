// Limity nieudanych logowań:
//  - per login: po N błędnych próbach konto blokowane na 15 min (N ustala administrator),
//  - per adres IP: po M nieudanych próbach w oknie 15 min adres blokowany na 15 min,
//    niezależnie od loginu (ochrona przed password spraying).
// Licznik per login działa także dla nieistniejących loginów – blokada nie zdradza, czy konto istnieje.
const { db, getSettings } = require('../db');
const config = require('../config');
const { logEvent } = require('./events');

const LOCK_MS = config.lockoutMs;
const IP_WINDOW_MS = config.lockoutMs;

const normLogin = (login) => String(login).trim().toLowerCase().slice(0, 64);

// --- per login ---

function getAccountLock(login) {
  const row = db.prepare('SELECT locked_until FROM account_lockouts WHERE login = ?').get(normLogin(login));
  return row && row.locked_until && row.locked_until > Date.now() ? row.locked_until : null;
}

// Zwraca czas końca blokady, jeśli ta próba ją spowodowała.
function registerAccountFailure(login, ip) {
  const key = normLogin(login);
  const now = Date.now();
  const { maxFailedLogins } = getSettings();
  const row = db.prepare('SELECT failed_count, locked_until FROM account_lockouts WHERE login = ?').get(key);
  // po wygaśnięciu blokady liczymy od nowa
  const count = (row && !(row.locked_until && row.locked_until <= now) ? row.failed_count : 0) + 1;

  if (count >= maxFailedLogins) {
    const until = now + LOCK_MS;
    db.prepare(
      `INSERT INTO account_lockouts (login, failed_count, locked_until) VALUES (?, 0, ?)
       ON CONFLICT(login) DO UPDATE SET failed_count = 0, locked_until = excluded.locked_until`
    ).run(key, until);
    logEvent('account_locked', { ip, login: key, details: `${count} nieudanych prób, blokada do ${new Date(until).toISOString().slice(11, 19)} UTC` });
    return until;
  }
  db.prepare(
    `INSERT INTO account_lockouts (login, failed_count, locked_until) VALUES (?, ?, NULL)
     ON CONFLICT(login) DO UPDATE SET failed_count = excluded.failed_count, locked_until = NULL`
  ).run(key, count);
  return null;
}

function resetAccount(login) {
  db.prepare('DELETE FROM account_lockouts WHERE login = ?').run(normLogin(login));
}

// --- per IP ---

function getIpBlock(ip) {
  const row = db.prepare('SELECT blocked_until FROM ip_limits WHERE ip = ?').get(ip);
  return row && row.blocked_until && row.blocked_until > Date.now() ? row.blocked_until : null;
}

function registerIpFailure(ip) {
  const now = Date.now();
  const { ipMaxFailedLogins } = getSettings();
  const row = db.prepare('SELECT failed_count, window_start, blocked_until FROM ip_limits WHERE ip = ?').get(ip);
  const windowExpired = !row || now - row.window_start > IP_WINDOW_MS || (row.blocked_until && row.blocked_until <= now);
  const count = windowExpired ? 1 : row.failed_count + 1;
  const windowStart = windowExpired ? now : row.window_start;

  let blockedUntil = null;
  if (count >= ipMaxFailedLogins) {
    blockedUntil = now + LOCK_MS;
    logEvent('ip_blocked', { ip, details: `${count} nieudanych prób w 15 min, blokada do ${new Date(blockedUntil).toISOString().slice(11, 19)} UTC` });
  }
  db.prepare(
    `INSERT INTO ip_limits (ip, failed_count, window_start, blocked_until) VALUES (?, ?, ?, ?)
     ON CONFLICT(ip) DO UPDATE SET failed_count = excluded.failed_count, window_start = excluded.window_start,
                                   blocked_until = excluded.blocked_until`
  ).run(ip, blockedUntil ? 0 : count, windowStart, blockedUntil);
  return blockedUntil;
}

function listIpBlocks() {
  return db.prepare('SELECT ip, blocked_until AS blockedUntil FROM ip_limits WHERE blocked_until > ? ORDER BY blocked_until DESC')
    .all(Date.now());
}

function clearIpBlocks() {
  db.prepare('DELETE FROM ip_limits').run();
}

module.exports = {
  getAccountLock, registerAccountFailure, resetAccount,
  getIpBlock, registerIpFailure, listIpBlocks, clearIpBlocks, normLogin,
};
