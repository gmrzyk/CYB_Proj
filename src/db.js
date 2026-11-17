// Warstwa bazy danych: SQLite wbudowany w Node.js (moduł node:sqlite).
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

// DATA_DIR pozwala uruchomić aplikację na osobnej bazie (np. do testów).
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(__dirname, '..', 'data');
const DB_PATH = path.join(DATA_DIR, 'app.db');

fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS roles (
  id    INTEGER PRIMARY KEY,
  name  TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS permissions (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  description  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_permissions (
  role_id        INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id  INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS users (
  id                    INTEGER PRIMARY KEY,
  login                 TEXT NOT NULL UNIQUE COLLATE NOCASE,
  full_name             TEXT NOT NULL,
  password_hash         TEXT NOT NULL,
  role_id               INTEGER NOT NULL REFERENCES roles(id),
  is_blocked            INTEGER NOT NULL DEFAULT 0,
  is_system             INTEGER NOT NULL DEFAULT 0,  -- 1 = stałe konto ADMIN
  must_change_password  INTEGER NOT NULL DEFAULT 0,
  otp_expires_at        INTEGER,                     -- ustawione, gdy aktualne hasło jest jednorazowe
  password_changed_at   INTEGER NOT NULL,
  created_at            INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS password_history (
  id             INTEGER PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  password_hash  TEXT NOT NULL,
  created_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
  id          INTEGER PRIMARY KEY,
  title       TEXT NOT NULL,
  content     TEXT NOT NULL,
  author_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

-- Moduł 2: liczniki nieudanych logowań per login (także nieistniejący – brak enumeracji kont)
CREATE TABLE IF NOT EXISTS account_lockouts (
  login         TEXT PRIMARY KEY COLLATE NOCASE,
  failed_count  INTEGER NOT NULL DEFAULT 0,
  locked_until  INTEGER
);

-- Moduł 2: liczniki nieudanych logowań per adres IP (ochrona przed password spraying)
CREATE TABLE IF NOT EXISTS ip_limits (
  ip            TEXT PRIMARY KEY,
  failed_count  INTEGER NOT NULL DEFAULT 0,
  window_start  INTEGER NOT NULL,
  blocked_until INTEGER
);

-- Moduł 2: dziennik zdarzeń bezpieczeństwa (przegląda go Audytor)
CREATE TABLE IF NOT EXISTS security_events (
  id          INTEGER PRIMARY KEY,
  created_at  INTEGER NOT NULL,
  type        TEXT NOT NULL,
  ip          TEXT,
  login       TEXT,
  details     TEXT
);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at);
`);

// Migracja bazy z modułu 1: kolumna oznaczająca konto-pułapkę (honeytoken).
if (!db.prepare('PRAGMA table_info(users)').all().some((c) => c.name === 'is_honeytoken')) {
  db.exec('ALTER TABLE users ADD COLUMN is_honeytoken INTEGER NOT NULL DEFAULT 0');
}

// --- Ustawienia (panel administratora) ---

const DEFAULT_SETTINGS = {
  min_password_length: '15',     // wariant 9: domyślnie 15
  date_rule_enabled: '0',        // wariant 9: reguła „hasło nie może być datą / zawierać roku 1950–2030”
  password_max_age_days: '0',    // 0 = hasło nie wygasa
  session_timeout_minutes: '15', // czas bezczynności sesji
  max_failed_logins: '5',        // moduł 2: po tylu błędnych próbach konto blokowane na 15 min
  ip_max_failed_logins: '20',    // moduł 2: limit nieudanych prób z jednego IP (w oknie 15 min)
};

const insertSetting = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) insertSetting.run(key, value);

function getSettings() {
  const rows = db.prepare('SELECT key, value FROM settings').all();
  const s = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return {
    minPasswordLength: Number(s.min_password_length),
    dateRuleEnabled: s.date_rule_enabled === '1',
    passwordMaxAgeDays: Number(s.password_max_age_days),
    sessionTimeoutMinutes: Number(s.session_timeout_minutes),
    maxFailedLogins: Number(s.max_failed_logins),
    ipMaxFailedLogins: Number(s.ip_max_failed_logins),
  };
}

function saveSettings(s) {
  const upd = db.prepare('UPDATE settings SET value = ? WHERE key = ?');
  transaction(() => {
    upd.run(String(s.minPasswordLength), 'min_password_length');
    upd.run(s.dateRuleEnabled ? '1' : '0', 'date_rule_enabled');
    upd.run(String(s.passwordMaxAgeDays), 'password_max_age_days');
    upd.run(String(s.sessionTimeoutMinutes), 'session_timeout_minutes');
    upd.run(String(s.maxFailedLogins), 'max_failed_logins');
    upd.run(String(s.ipMaxFailedLogins), 'ip_max_failed_logins');
  });
}

function transaction(fn) {
  db.exec('BEGIN');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

function getUserPermissions(roleId) {
  return db
    .prepare(
      `SELECT p.name FROM permissions p
       JOIN role_permissions rp ON rp.permission_id = p.id
       WHERE rp.role_id = ?`
    )
    .all(roleId)
    .map((r) => r.name);
}

module.exports = { db, DB_PATH, DATA_DIR, getSettings, saveSettings, transaction, getUserPermissions };
