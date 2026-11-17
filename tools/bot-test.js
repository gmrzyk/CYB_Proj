#!/usr/bin/env node
// Skrypt symulujący bota atakującego logowanie WŁASNEJ aplikacji (moduł 2).
// Uruchamia kolejne scenariusze ataku i sprawdza, które zabezpieczenia zadziałały
// (na podstawie odpowiedzi HTTP oraz dziennika zdarzeń – plik CSV z modułu 3).
//
// Użycie:  npm run bot-test                     (aplikacja na http://localhost:3000)
//          node tools/bot-test.js --url http://localhost:3000 --log data/security-log.csv
//
// Testy wolno wykonywać wyłącznie na własnej aplikacji.

const path = require('node:path');
const fs = require('node:fs');

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith('--') ? [...acc, [a.slice(2), all[i + 1]]] : acc), [])
);
const BASE = (args.url || 'http://localhost:3000').replace(/\/$/, '');
const LOG_FILE = path.resolve(args.log || path.join(process.env.DATA_DIR || path.join(__dirname, '..', 'data'), 'security-log.csv'));

if (!/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(BASE)) {
  console.error('Skrypt atakuje wyłącznie aplikację uruchomioną lokalnie (localhost).');
  process.exit(1);
}

const USER_AGENT = 'Mozilla/5.0 (compatible; BotTest/1.0; +cyber-modul2)';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- dziennik zdarzeń (tylko odczyt pliku CSV) ---
const db = fs.existsSync(LOG_FILE); // czy dziennik jest dostępny
function readLog() {
  if (!db) return [];
  // kolumny: seq,timestamp_utc,user,ip,action,... – seq i action nie zawierają przecinków ani cudzysłowów
  return fs.readFileSync(LOG_FILE, 'utf8').split(String.fromCharCode(10)).slice(1)
    .map((l) => l.trim()).filter(Boolean)
    .map((l) => { const c = l.split(','); return { seq: Number(c[0]), action: c[4] }; });
}
const lastEventId = () => readLog().reduce((m, e) => Math.max(m, e.seq || 0), 0);
const eventsSince = (id) => {
  const counts = {};
  for (const e of readLog()) if (e.seq > id) counts[e.action] = (counts[e.action] || 0) + 1;
  return Object.entries(counts).map(([type, n]) => ({ type, n }));
};

// --- HTTP ---
async function attempt(login, password, extra = {}) {
  const res = await fetch(`${BASE}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': USER_AGENT },
    body: JSON.stringify({ login, password, ...extra }), // bot nie ma tokenu reCAPTCHA
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, error: data.error || '' };
}

const STATUS_LABEL = {
  200: 'zalogowano (!)',
  400: '400 odrzucone – brak/niepoprawna CAPTCHA',
  401: '401 „Login lub hasło niepoprawne”',
  423: '423 konto zablokowane',
  429: '429 adres IP zablokowany',
};

const DEFENSES = {
  honeypot: 'Pułapka na boty (ukryte pole)',
  honeytoken: 'Konto-pułapka → alert Canarytokens',
  captcha_failed: 'reCAPTCHA',
  account_locked: 'Blokada konta po N próbach',
  account_locked_attempt: 'Blokada konta po N próbach',
  ip_blocked: 'Limit prób z jednego IP',
  ip_blocked_attempt: 'Limit prób z jednego IP',
};

// --- scenariusze ---
const SCENARIOS = [
  {
    name: 'Bot wypełnia wszystkie pola formularza (honeypot)',
    attempts: [['czytelnik1', 'qwerty123'], ['czytelnik1', 'password1'], ['czytelnik1', 'zaq12wsx']],
    extra: { website: 'http://cheap-pills.example' },
  },
  {
    name: 'Próba logowania na konto-pułapkę „administrator”',
    attempts: [['administrator', 'admin123'], ['administrator', 'P@ssw0rd']],
  },
  {
    name: 'Brute force – wiele haseł na jedno konto',
    attempts: ['123456', 'password', 'qwerty', 'haslo123', 'Polska2024', 'zaq1@WSX', 'iloveyou', 'admin1']
      .map((p) => ['czytelnik2', p]),
  },
  {
    name: 'Credential stuffing – pary login/hasło z wycieku',
    attempts: [['jan.kowalski', 'Kowalski1985'], ['redaktor1', 'redaktor1!'], ['anna.nowak', 'Wiosna2023'],
      ['audytor1', 'audytor123'], ['m.wisniewski', 'Haslo1234']],
  },
  {
    name: 'Password spraying – jedno hasło na wielu kontach',
    attempts: ['audytor1', 'audytor2', 'redaktor1', 'redaktor2', 'redaktor3', 'czytelnik1', 'czytelnik2',
      'czytelnik3', 'ADMIN', 'kierownik'].map((l) => [l, 'Haslo123!']),
  },
];

async function main() {
  let cfg;
  try {
    cfg = await (await fetch(`${BASE}/api/public-config`)).json();
  } catch {
    console.error(`Brak połączenia z ${BASE} – uruchom aplikację (npm start).`);
    process.exit(1);
  }

  console.log('='.repeat(78));
  console.log(`TEST BOTA – cel: ${BASE}`);
  console.log(`Tryb CAPTCHA na serwerze: ${cfg.captchaDisabled ? 'WYŁĄCZONA (symulacja bota rozwiązującego CAPTCHA)' : 'włączona (bot nie ma tokenu)'}`);
  console.log(`Dziennik zdarzeń: ${db ? LOG_FILE : 'niedostępny – zestawienie tylko z odpowiedzi HTTP'}`);
  console.log('='.repeat(78));

  const triggered = new Set();
  const results = [];

  for (const sc of SCENARIOS) {
    const startId = lastEventId();
    const statuses = {};
    let firstBlocked = null;
    let succeeded = 0;

    for (const [i, [login, password]] of sc.attempts.entries()) {
      const r = await attempt(login, password, sc.extra);
      statuses[r.status] = (statuses[r.status] || 0) + 1;
      if (r.status === 200) succeeded++;
      if ((r.status === 423 || r.status === 429) && firstBlocked === null) firstBlocked = i + 1;
      await sleep(60);
    }

    const events = eventsSince(startId);
    const defenses = [...new Set(events.map((e) => DEFENSES[e.type]).filter(Boolean))];
    for (const s of Object.keys(statuses)) {
      if (s === '400') defenses.push(DEFENSES.captcha_failed);
      if (s === '423') defenses.push(DEFENSES.account_locked);
      if (s === '429') defenses.push(DEFENSES.ip_blocked);
    }
    const uniq = [...new Set(defenses)];
    uniq.forEach((d) => triggered.add(d));
    results.push({ name: sc.name, attempts: sc.attempts.length, statuses, succeeded, firstBlocked, defenses: uniq });

    console.log(`\n▶ ${sc.name}`);
    console.log(`  Prób: ${sc.attempts.length}, udanych logowań: ${succeeded}`);
    for (const [s, n] of Object.entries(statuses)) console.log(`    ${String(n).padStart(3)} × ${STATUS_LABEL[s] || s}`);
    if (firstBlocked) console.log(`  Pierwsza blokada przy próbie nr ${firstBlocked}`);
    if (db) for (const e of events) console.log(`    dziennik: ${e.type} × ${e.n}`);
    console.log(`  Zadziałało: ${uniq.length ? uniq.join(', ') : 'tylko weryfikacja hasła (próby wliczone do limitu IP)'}`);
  }

  // --- zestawienie ---
  console.log('\n' + '='.repeat(78));
  console.log('ZESTAWIENIE – które zabezpieczenia zadziałały');
  console.log('='.repeat(78));
  const all = [
    [DEFENSES.honeypot, 'ukryte pole wypełnione przez bota'],
    [DEFENSES.honeytoken, 'próba użycia konta, którego nikt uprawniony nie używa'],
    [DEFENSES.captcha_failed, cfg.captchaDisabled ? 'wyłączona w tym przebiegu (symulacja bota, który ją obchodzi)' : 'bot nie przedstawił ważnego tokenu'],
    [DEFENSES.account_locked, cfg.captchaDisabled ? 'po przekroczeniu limitu błędnych haseł' : 'nieosiągnięta – CAPTCHA zatrzymała bota, zanim sprawdzono hasło'],
    [DEFENSES.ip_blocked, 'próby z jednego IP niezależnie od loginu (password spraying)'],
  ];
  for (const [name, note] of all) {
    const ok = triggered.has(name);
    console.log(`  ${ok ? '[✔]' : '[ ]'} ${name.padEnd(36)} ${ok ? '' : '– '}${note}`);
  }
  const totalOk = results.reduce((a, r) => a + r.succeeded, 0);
  console.log(`\nUdane logowania bota: ${totalOk} ${totalOk === 0 ? '– żaden atak się nie powiódł.' : '(!)'}`);
  console.log('Uwaga: test zablokował adres localhost. Aby zalogować się ponownie: npm run unblock');
}

main().catch((err) => { console.error(err); process.exit(1); });
