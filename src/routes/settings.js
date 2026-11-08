// Panel administratora: polityka haseł, sesji i limitów logowania; dziennik zdarzeń.
const express = require('express');
const { db, getSettings, saveSettings } = require('../db');
const { MAX_PASSWORD_LENGTH } = require('../security/policy');
const { protect } = require('../middleware/auth');
const guard = require('../security/loginGuard');
const { logEvent, EVENT_TYPES } = require('../security/events');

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
  if (errors.length) return res.status(400).json({ errors });

  saveSettings(s);
  res.json({ ok: true });
});

// Zablokowane adresy IP (limit prób niezależny od loginu).
router.get('/security/ip-blocks', ...protect('settings.view'), (req, res) => {
  res.json(guard.listIpBlocks());
});

router.delete('/security/ip-blocks', ...protect('settings.manage'), (req, res) => {
  guard.clearIpBlocks();
  logEvent('ip_blocks_cleared', { ip: req.ip, login: req.user.login });
  res.json({ ok: true });
});

// Dziennik zdarzeń bezpieczeństwa – tylko odczyt.
router.get('/events', ...protect('events.view'), (req, res) => {
  const type = typeof req.query.type === 'string' && EVENT_TYPES[req.query.type] ? req.query.type : null;
  const limit = Math.min(Math.max(Number(req.query.limit) || 200, 1), 1000);
  const rows = type
    ? db.prepare('SELECT * FROM security_events WHERE type = ? ORDER BY id DESC LIMIT ?').all(type, limit)
    : db.prepare('SELECT * FROM security_events ORDER BY id DESC LIMIT ?').all(limit);
  res.json({
    types: EVENT_TYPES,
    events: rows.map((e) => ({ id: e.id, createdAt: e.created_at, type: e.type, label: EVENT_TYPES[e.type] || e.type, ip: e.ip, login: e.login, details: e.details })),
  });
});

module.exports = router;
