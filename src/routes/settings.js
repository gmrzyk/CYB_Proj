// Panel administratora: polityka haseł, sesji i limitów logowania; dziennik zdarzeń.
const express = require('express');
const { getSettings, saveSettings } = require('../db');
const { MAX_PASSWORD_LENGTH } = require('../security/policy');
const { protect } = require('../middleware/auth');
const guard = require('../security/loginGuard');
const { logEvent, EVENT_TYPES } = require('../security/events');
const auditLog = require('../security/auditLog');
const { checkSettingsChange } = require('../security/alerts');

const SETTING_LABELS = {
  minPasswordLength: 'min. długość hasła',
  dateRuleEnabled: 'reguła wariantu 9',
  passwordMaxAgeDays: 'ważność hasła (dni)',
  sessionTimeoutMinutes: 'bezczynność sesji (min)',
  maxFailedLogins: 'limit prób na konto',
  ipMaxFailedLogins: 'limit prób z IP',
};

const router = express.Router();

const intInRange = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

router.get('/settings', ...protect('settings.view'), (req, res) => {
  res.json(getSettings());
});

router.put('/settings', ...protect('settings.manage'), (req, res) => {
  const b = req.body ?? {};
  const s = {
    minPasswordLength: Number(b.minPasswordLength),
    dateRuleEnabled: b.dateRuleEnabled === true,
    passwordMaxAgeDays: Number(b.passwordMaxAgeDays),
    sessionTimeoutMinutes: Number(b.sessionTimeoutMinutes),
    maxFailedLogins: Number(b.maxFailedLogins),
    ipMaxFailedLogins: Number(b.ipMaxFailedLogins),
  };
  const errors = [];
  if (!intInRange(s.minPasswordLength, 8, MAX_PASSWORD_LENGTH)) {
    errors.push(`Minimalna długość hasła: liczba 8–${MAX_PASSWORD_LENGTH}.`);
  }
  if (!intInRange(s.passwordMaxAgeDays, 0, 3650)) errors.push('Ważność hasła: 0–3650 dni (0 = bez wygasania).');
  if (!intInRange(s.sessionTimeoutMinutes, 1, 1440)) errors.push('Czas bezczynności sesji: 1–1440 minut.');
  if (!intInRange(s.maxFailedLogins, 1, 50)) errors.push('Limit błędnych logowań na konto: 1–50.');
  if (!intInRange(s.ipMaxFailedLogins, 1, 1000)) errors.push('Limit nieudanych prób z jednego IP: 1–1000.');
  if (errors.length) {
    logEvent('admin_action_failed', { user: req.user.login, ip: req.ip, details: `zmiana ustawień odrzucona: ${errors.join(' ')}` });
    return res.status(400).json({ errors });
  }

  const before = getSettings();
  saveSettings(s);
  const show = (v) => (typeof v === 'boolean' ? (v ? 'wł.' : 'wył.') : v);
  const diff = Object.keys(SETTING_LABELS).filter((k) => before[k] !== s[k]).map((k) => `${SETTING_LABELS[k]}: ${show(before[k])} → ${show(s[k])}`);
  if (diff.length) {
    logEvent('settings_changed', { user: req.user.login, ip: req.ip, details: diff.join('; ') });
    checkSettingsChange(before, s, { user: req.user.login, ip: req.ip }); // reguła detekcji z wariantu 9
  }
  res.json({ ok: true });
});

// Zablokowane adresy IP (limit prób niezależny od loginu).
router.get('/security/ip-blocks', ...protect('settings.view'), (req, res) => {
  res.json(guard.listIpBlocks());
});

router.delete('/security/ip-blocks', ...protect('settings.manage'), (req, res) => {
  guard.clearIpBlocks();
  logEvent('ip_blocks_cleared', { user: req.user.login, ip: req.ip, details: 'wyczyszczono blokady i liczniki prób dla wszystkich adresów IP' });
  res.json({ ok: true });
});

// --- Dziennik zdarzeń (moduł 3) ---
// Tylko odczyt, eksport i weryfikacja – aplikacja nie ma żadnej operacji edycji ani usuwania wpisów.

function filtersFrom(q) {
  const str = (v) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : undefined);
  // daty z formularza (RRRR-MM-DD) interpretujemy jako dni w UTC: od 00:00:00 do 23:59:59.999
  const day = (v, endOfDay) => (/^\d{4}-\d{2}-\d{2}$/.test(v || '') ? `${v}T${endOfDay ? '23:59:59.999' : '00:00:00.000'}Z` : undefined);
  return {
    user: str(q.user),
    action: EVENT_TYPES[q.type] ? q.type : undefined,
    from: day(q.from, false),
    to: day(q.to, true),
  };
}

const describeFilters = (f) =>
  Object.entries(f).filter(([, v]) => v).map(([k, v]) => `${k}=${v}`).join(', ') || 'bez filtrów';

// Lista zdarzeń z filtrowaniem (użytkownik, data, typ). Administrator i Audytor.
router.get('/events', ...protect('events.view'), (req, res) => {
  const filters = filtersFrom(req.query);
  const limit = Math.min(Math.max(Number(req.query.limit) || 500, 1), 5000);
  const events = auditLog.list({ ...filters, limit }).map((e) => ({ ...e, label: EVENT_TYPES[e.action] || e.action }));
  res.json({ types: EVENT_TYPES, events, canVerify: req.user.permissions.includes('events.verify') });
});

// Eksport (z tymi samymi filtrami) do pliku CSV – razem z kolumną HMAC. Operacja jest rejestrowana.
router.get('/events/export', ...protect('events.view'), (req, res) => {
  const filters = filtersFrom(req.query);
  const csv = auditLog.exportCsv(filters);
  logEvent('log_exported', { user: req.user.login, ip: req.ip, details: `eksport CSV (${describeFilters(filters)})` });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="dziennik-zdarzen-${stamp}.csv"`);
  res.send('\ufeff' + csv); // BOM – poprawne polskie znaki w Excelu
});

// Weryfikacja integralności całego dziennika – tylko administrator. Operacja jest rejestrowana.
router.post('/events/verify', ...protect('events.verify'), (req, res) => {
  const report = auditLog.verify();
  const changed = report.invalid.map((i) => i.seq ?? `linia ${i.line}`).join(', ');
  const removed = report.missing.map((m) => (m.from === m.to ? m.from : `${m.from}–${m.to}`)).join(', ');
  const summary = report.intact
    ? `dziennik nienaruszony (${report.total} wpisów)`
    : `WYKRYTO INGERENCJĘ: ${[changed && `zmienione wpisy ${changed}`, removed && `usunięte wpisy ${removed}`].filter(Boolean).join('; ')}`;
  logEvent('log_verified', { user: req.user.login, ip: req.ip, details: summary, result: report.intact ? 'sukces' : 'błąd' });
  res.json(report);
});

module.exports = router;
