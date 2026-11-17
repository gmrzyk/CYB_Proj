// Reguły detekcji (moduł 3). Alert trafia do dziennika zdarzeń oraz – zgodnie z wariantem 9 –
// do osobnego pliku alertów data/alerts.csv.
//  1. ≥ 5 nieudanych logowań na jedno konto w ciągu 5 minut (reguła obowiązkowa),
//  2. zmiana ustawień osłabiająca ochronę (wariant 9) – np. krótsze hasła, wyższe limity prób,
//     wyłączona reguła haseł albo uruchomienie z wyłączoną CAPTCHA.
//  Dodatkowo: alerty Canarytokens odebrane przez webhook (zadanie dodatkowe).
const fs = require('node:fs');
const path = require('node:path');
const { DATA_DIR } = require('../db');
const { logEvent, onEvent } = require('./events');
const { clean, csvField } = require('./auditLog');

const ALERTS_FILE = path.join(DATA_DIR, 'alerts.csv');
const ALERTS_HEADER = 'timestamp_utc,rule,severity,user,ip,description';

function raiseAlert(rule, severity, { user = '', ip = '', description }) {
  if (!fs.existsSync(ALERTS_FILE)) fs.writeFileSync(ALERTS_FILE, ALERTS_HEADER + '\n');
  const row = [new Date().toISOString(), rule, severity, clean(user, 64), clean(ip, 64), clean(description, 500)];
  fs.appendFileSync(ALERTS_FILE, row.map(csvField).join(',') + '\n');
  logEvent('alert', { user, ip, details: `[${rule}] ${description}` });
}

// --- reguła 1: ≥ 5 nieudanych logowań na jedno konto w ciągu 5 minut ---

const FAIL_WINDOW_MS = 5 * 60 * 1000;
const FAIL_THRESHOLD = 5;
const failures = new Map();     // login -> [czasy nieudanych prób]
const lastAlertAt = new Map();  // login -> czas ostatniego alertu (bez powtórek w tym samym oknie)

onEvent((e) => {
  if (e.action !== 'login_failed' || !e.user) return;
  const key = e.user.toLowerCase();
  const now = Date.parse(e.timestamp);
  const recent = (failures.get(key) || []).filter((t) => now - t <= FAIL_WINDOW_MS);
  recent.push(now);
  failures.set(key, recent);
  if (recent.length >= FAIL_THRESHOLD && !(now - (lastAlertAt.get(key) || 0) <= FAIL_WINDOW_MS)) {
    lastAlertAt.set(key, now);
    raiseAlert('5-nieudanych-logowan-w-5-min', 'wysoki', {
      user: e.user, ip: e.ip,
      description: `${recent.length} nieudanych logowań na konto „${e.user}” w ciągu 5 minut (ostatnie z IP ${e.ip})`,
    });
  }
});

// --- reguła 2 (wariant 9): zmiana ustawień osłabiająca ochronę ---

const WEAKENING = [
  ['minPasswordLength', (a, b) => b < a, (a, b) => `minimalna długość hasła ${a} → ${b}`],
  ['dateRuleEnabled', (a, b) => a && !b, () => 'wyłączono regułę haseł wariantu 9 (data / rok 1950–2030)'],
  ['passwordMaxAgeDays', (a, b) => (a > 0 && b === 0) || (a > 0 && b > a), (a, b) => `ważność hasła ${a} → ${b === 0 ? 'bez wygasania' : b} dni`],
  ['sessionTimeoutMinutes', (a, b) => b > a, (a, b) => `czas bezczynności sesji ${a} → ${b} min`],
  ['maxFailedLogins', (a, b) => b > a, (a, b) => `limit błędnych logowań na konto ${a} → ${b}`],
  ['ipMaxFailedLogins', (a, b) => b > a, (a, b) => `limit prób z jednego IP ${a} → ${b}`],
];

function checkSettingsChange(before, after, { user, ip }) {
  const weakened = WEAKENING.filter(([k, isWeaker]) => isWeaker(before[k], after[k])).map(([k, , text]) => text(before[k], after[k]));
  if (weakened.length) {
    raiseAlert('oslabienie-ustawien-ochrony', 'wysoki', { user, ip, description: `Osłabiono ochronę: ${weakened.join('; ')}` });
  }
  return weakened;
}

module.exports = { raiseAlert, checkSettingsChange, ALERTS_FILE };
