// Logowanie, wylogowanie, dane bieżącego użytkownika, zmiana hasła.
const express = require('express');
const { db, getSettings, transaction } = require('../db');
const { hashPassword, verifyPassword, verifyDummy } = require('../security/passwords');
const { validatePassword, describePolicy, MAX_PASSWORD_LENGTH } = require('../security/policy');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

const LOGIN_ERROR = 'Login lub hasło niepoprawne';
const DAY_MS = 24 * 60 * 60 * 1000;

router.post('/login', async (req, res) => {
  const login = typeof req.body?.login === 'string' ? req.body.login.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!login || !password || password.length > MAX_PASSWORD_LENGTH * 4) {
    return res.status(401).json({ error: LOGIN_ERROR });
  }

  const user = db.prepare('SELECT * FROM users WHERE login = ?').get(login);

  // Ten sam komunikat i podobny czas odpowiedzi niezależnie od przyczyny błędu
  // (brak konta, złe hasło, konto zablokowane, wygasłe hasło jednorazowe).
  if (!user) {
    await verifyDummy(password);
    return res.status(401).json({ error: LOGIN_ERROR });
  }
  const passwordOk = await verifyPassword(user.password_hash, password);
  const otpExpired = user.otp_expires_at !== null && Date.now() > user.otp_expires_at;
  if (!passwordOk || user.is_blocked || otpExpired) {
    return res.status(401).json({ error: LOGIN_ERROR });
  }

  // Hasło wymaga zmiany: jednorazowe / nadane przez admina lub przeterminowane.
  const { passwordMaxAgeDays } = getSettings();
  const passwordExpired = passwordMaxAgeDays > 0 && Date.now() - user.password_changed_at > passwordMaxAgeDays * DAY_MS;
  const mustChange = !!user.must_change_password || passwordExpired;

  // Nowy identyfikator sesji po zalogowaniu (ochrona przed session fixation).
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Błąd sesji.' });
    req.session.userId = user.id;
    req.session.lastActivity = Date.now();
    req.session.mustChangePassword = mustChange;
    req.session.mustChangeReason = user.must_change_password ? 'first-login' : passwordExpired ? 'expired' : null;
    req.session.save(() => res.json({ ok: true, mustChangePassword: mustChange }));
  });
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('sid');
    res.json({ ok: true });
  });
});

router.get('/me', requireAuth, (req, res) => {
  const settings = getSettings();
  res.json({
    ...req.user,
    mustChangePassword: !!req.session.mustChangePassword,
    mustChangeReason: req.session.mustChangeReason || null,
    sessionTimeoutMinutes: settings.sessionTimeoutMinutes,
    passwordPolicy: describePolicy(settings),
  });
});

router.post('/change-password', requireAuth, async (req, res) => {
  const { oldPassword, newPassword, confirmPassword } = req.body ?? {};
  if (typeof newPassword !== 'string' || typeof confirmPassword !== 'string') {
    return res.status(400).json({ errors: ['Podaj nowe hasło dwukrotnie.'] });
  }

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  const forced = !!req.session.mustChangePassword;

  // Zwykła zmiana hasła wymaga starego hasła. Przy wymuszonej zmianie (pierwsze logowanie /
  // wygasłe hasło) użytkownik dopiero co uwierzytelnił się tym hasłem.
  if (!forced) {
    if (typeof oldPassword !== 'string' || !(await verifyPassword(user.password_hash, oldPassword))) {
      return res.status(400).json({ errors: ['Stare hasło jest niepoprawne.'] });
    }
  }

  if (newPassword !== confirmPassword) {
    return res.status(400).json({ errors: ['Nowe hasła nie są identyczne.'] });
  }

  const errors = validatePassword(newPassword, getSettings());
  if (errors.length) return res.status(400).json({ errors });

  // Nowe hasło musi różnić się od aktualnego i od wszystkich poprzednich.
  const previous = db.prepare('SELECT password_hash FROM password_history WHERE user_id = ?').all(user.id);
  for (const hash of [user.password_hash, ...previous.map((p) => p.password_hash)]) {
    if (await verifyPassword(hash, newPassword)) {
      return res.status(400).json({ errors: ['Nowe hasło musi różnić się od poprzednich haseł.'] });
    }
  }

  const newHash = await hashPassword(newPassword);
  const now = Date.now();
  transaction(() => {
    db.prepare(
      `UPDATE users SET password_hash = ?, must_change_password = 0, otp_expires_at = NULL,
                        password_changed_at = ? WHERE id = ?`
    ).run(newHash, now, user.id);
    db.prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)').run(
      user.id,
      newHash,
      now
    );
  });

  req.session.mustChangePassword = false;
  req.session.mustChangeReason = null;
  res.json({ ok: true });
});

module.exports = router;
