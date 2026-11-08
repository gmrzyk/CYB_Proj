// Dziennik zdarzeń bezpieczeństwa (tabela security_events). Przegląda go Audytor.
const { db } = require('../db');

const EVENT_TYPES = {
  login_success: 'Udane logowanie',
  login_failed: 'Nieudane logowanie',
  account_locked: 'Blokada konta (limit prób)',
  account_locked_attempt: 'Próba logowania na zablokowane konto',
  account_unlocked: 'Odblokowanie konta przez administratora',
  ip_blocked: 'Blokada adresu IP (limit prób)',
  ip_blocked_attempt: 'Próba logowania z zablokowanego IP',
  ip_blocks_cleared: 'Wyczyszczenie blokad IP przez administratora',
  captcha_failed: 'Odrzucona weryfikacja CAPTCHA',
  honeypot: 'Wypełnione pole-pułapka (bot)',
  honeytoken: 'Użycie konta-pułapki (honeytoken)',
  password_changed: 'Zmiana hasła',
};

const insert = db.prepare(
  'INSERT INTO security_events (created_at, type, ip, login, details) VALUES (?, ?, ?, ?, ?)'
);

function logEvent(type, { ip = null, login = null, details = null } = {}) {
  insert.run(Date.now(), type, ip, login ? String(login).slice(0, 64) : null, details);
  console.log(`[security] ${type}${login ? ` login=${login}` : ''}${ip ? ` ip=${ip}` : ''}${details ? ` (${details})` : ''}`);
}

module.exports = { logEvent, EVENT_TYPES };
