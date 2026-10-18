// Panel administratora: polityka haseł i sesji.
const express = require('express');
const { getSettings, saveSettings } = require('../db');
const { MAX_PASSWORD_LENGTH } = require('../security/policy');
const { protect } = require('../middleware/auth');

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
  };
  const errors = [];
  if (!intInRange(s.minPasswordLength, 8, MAX_PASSWORD_LENGTH)) {
    errors.push(`Minimalna długość hasła: liczba 8–${MAX_PASSWORD_LENGTH}.`);
  }
  if (!intInRange(s.passwordMaxAgeDays, 0, 3650)) errors.push('Ważność hasła: 0–3650 dni (0 = bez wygasania).');
  if (!intInRange(s.sessionTimeoutMinutes, 1, 1440)) errors.push('Czas bezczynności sesji: 1–1440 minut.');
  if (errors.length) return res.status(400).json({ errors });

  saveSettings(s);
  res.json({ ok: true });
});

module.exports = router;
