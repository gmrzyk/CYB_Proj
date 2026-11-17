// Dziennik zdarzeń bezpieczeństwa (moduł 3, wariant 9):
//  - format: plik CSV (data/security-log.csv), czas w UTC,
//  - integralność: HMAC-SHA256 każdego wpisu z tajnym kluczem z pliku konfiguracyjnego (.env),
//    w osobnej kolumnie „hmac”.
// Dodatkowo każdy wpis ma kolejny numer (seq) objęty podpisem, a numer ostatniego wpisu
// jest zapisywany w bazie – dzięki temu weryfikacja wykrywa też usunięcie wpisów (luka w numeracji
// lub brak wpisów na końcu pliku), a nie tylko ich zmianę.
// Aplikacja tylko dopisuje do pliku – nie ma żadnej funkcji edycji ani usuwania wpisów.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const config = require('../config');
const { db, DATA_DIR } = require('../db');

const LOG_FILE = path.join(DATA_DIR, 'security-log.csv');
const COLUMNS = ['seq', 'timestamp_utc', 'user', 'ip', 'action', 'description', 'result', 'hmac'];
const HEADER = COLUMNS.join(',');

// --- ochrona przed log injection ---

// Usuwa znaki nowej linii i sterujące (podrobienie kolejnego wpisu), ogranicza długość.
function clean(value, max = 300) {
  return String(value ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .slice(0, max)
    .trim()
    .replace(/^'+(?=[=+\-@])/, ''); // apostrof przed formułą dodaje dopiero zapis CSV
}

// Pole CSV: cudzysłowy podwajane; wartość zaczynająca się od = + - @ poprzedzona apostrofem
// (ochrona przed wstrzyknięciem formuły przy otwarciu pliku w arkuszu kalkulacyjnym).
function csvField(value) {
  let v = String(value);
  if (/^[=+\-@]/.test(v)) v = `'${v}`;
  return /[",]/.test(v) || v !== v.trim() ? `"${v.replace(/"/g, '""')}"` : v;
}

function parseCsvLine(line) {
  const out = [];
  let cur = '', quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { out.push(cur); cur = ''; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

// --- podpis ---

const unformula = (v) => (/^'[=+\-@]/.test(v) ? v.slice(1) : v);

function computeHmac(fields) {
  // Podpisujemy tablicę pól w postaci JSON – jednoznaczne granice między polami.
  return crypto.createHmac('sha256', config.logHmacKey).update(JSON.stringify(fields)).digest('hex');
}

// --- stan (numer ostatniego wpisu) ---

const getStoredLastSeq = () => Number(db.prepare("SELECT value FROM settings WHERE key = 'audit_last_seq'").get()?.value || 0);
const storeLastSeq = (seq) =>
  db.prepare("INSERT INTO settings (key, value) VALUES ('audit_last_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(String(seq));

let lastSeq = 0;

function readRows() {
  if (!fs.existsSync(LOG_FILE)) return [];
  return fs.readFileSync(LOG_FILE, 'utf8').split(/\r?\n/).slice(1).filter((l) => l.trim() !== '');
}

function toEntry(cols) {
  const [seq, timestamp, user, ip, action, description, result, hmac] = cols.map(unformula);
  return { seq: Number(seq), timestamp, user, ip, action, description, result, hmac };
}

// --- zapis ---

function append({ user, ip, action, description, result }) {
  const seq = lastSeq + 1;
  const fields = [String(seq), new Date().toISOString(), clean(user, 64), clean(ip, 64), clean(action, 64), clean(description), clean(result, 16)];
  const hmac = computeHmac(fields);
  fs.appendFileSync(LOG_FILE, [...fields, hmac].map(csvField).join(',') + '\n');
  lastSeq = seq;
  storeLastSeq(seq);
  return toEntry([...fields, hmac]);
}

// Jednorazowe przeniesienie zdarzeń z modułu 2 (tabela security_events) do dziennika CSV.
function importLegacy(resultFor) {
  const rows = db.prepare('SELECT * FROM security_events ORDER BY id').all();
  for (const e of rows) {
    const seq = lastSeq + 1;
    const fields = [String(seq), new Date(e.created_at).toISOString(), clean(e.login, 64), clean(e.ip, 64), clean(e.type, 64),
      clean(`[import z modułu 2] ${e.details || ''}`), resultFor(e.type)];
    fs.appendFileSync(LOG_FILE, [...fields, computeHmac(fields)].map(csvField).join(',') + '\n');
    lastSeq = seq;
  }
  storeLastSeq(lastSeq);
  return rows.length;
}

function init(resultFor) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(LOG_FILE)) {
    fs.writeFileSync(LOG_FILE, HEADER + '\n');
    lastSeq = 0;
    const n = importLegacy(resultFor);
    if (n) console.log(`[audit] Przeniesiono ${n} zdarzeń z bazy (moduł 2) do ${LOG_FILE}`);
    return;
  }
  const rows = readRows();
  const last = rows.length ? Number(parseCsvLine(rows[rows.length - 1])[0]) : 0;
  // Kontynuujemy numerację od wyższej wartości – usunięcie końcówki pliku nie „zresetuje” licznika.
  lastSeq = Math.max(Number.isFinite(last) ? last : 0, getStoredLastSeq());
}

// --- odczyt z filtrowaniem ---

function list({ user, from, to, action, limit = 500 } = {}) {
  const fromTs = from ? Date.parse(from) : null;
  const toTs = to ? Date.parse(to) : null;
  const u = user ? user.toLowerCase() : null;
  const out = [];
  for (const line of readRows()) {
    const e = toEntry(parseCsvLine(line));
    const ts = Date.parse(e.timestamp);
    if (u && !e.user.toLowerCase().includes(u)) continue;
    if (action && e.action !== action) continue;
    if (fromTs !== null && ts < fromTs) continue;
    if (toTs !== null && ts > toTs) continue;
    out.push(e);
  }
  return out.reverse().slice(0, limit);
}

function exportCsv(filters) {
  const rows = list({ ...filters, limit: Infinity }).reverse();
  return HEADER + '\n' + rows
    .map((e) => [e.seq, e.timestamp, e.user, e.ip, e.action, e.description, e.result, e.hmac].map(csvField).join(','))
    .join('\n') + '\n';
}

// --- weryfikacja integralności ---

function verify() {
  const report = { intact: true, total: 0, invalid: [], missing: [], fileExists: fs.existsSync(LOG_FILE) };
  if (!report.fileExists) {
    report.intact = false;
    report.invalid.push({ seq: null, reason: 'brak pliku dziennika' });
    return report;
  }
  const lines = fs.readFileSync(LOG_FILE, 'utf8').split(/\r?\n/);
  if (lines[0] !== HEADER) report.invalid.push({ seq: null, line: 1, reason: 'zmieniony nagłówek pliku' });

  let expected = 1;
  lines.slice(1).forEach((line, i) => {
    if (line.trim() === '') return;
    report.total++;
    const cols = parseCsvLine(line);
    if (cols.length !== COLUMNS.length) {
      report.invalid.push({ seq: Number(cols[0]) || null, line: i + 2, reason: 'uszkodzona struktura wiersza' });
      return;
    }
    const fields = cols.slice(0, 7).map(unformula);
    const seq = Number(fields[0]);
    const okHmac = /^[0-9a-f]{64}$/.test(cols[7]) &&
      crypto.timingSafeEqual(Buffer.from(computeHmac(fields), 'hex'), Buffer.from(cols[7], 'hex'));
    if (!okHmac) report.invalid.push({ seq, line: i + 2, reason: 'niezgodny HMAC – wpis zmieniony' });
    if (Number.isInteger(seq) && seq > expected) report.missing.push({ from: expected, to: seq - 1, reason: 'luka w numeracji – usunięte wpisy' });
    if (Number.isInteger(seq) && seq >= expected) expected = seq + 1;
  });

  const storedLast = getStoredLastSeq();
  if (storedLast >= expected) report.missing.push({ from: expected, to: storedLast, reason: 'brak wpisów na końcu dziennika' });

  report.intact = report.invalid.length === 0 && report.missing.length === 0;
  return report;
}

module.exports = { init, append, list, exportCsv, verify, LOG_FILE, clean, csvField, parseCsvLine };
