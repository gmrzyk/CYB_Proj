// Logowanie, wylogowanie, dane bieżącego użytkownika, zmiana hasła.
const express = require('express');
const { db, getSettings, transaction } = require('../db');
const { hashPassword, verifyPassword, verifyDummy } = require('../security/passwords');
const { validatePassword, describePolicy, MAX_PASSWORD_LENGTH } = require('../security/policy');
const { requireAuth } = require('../middleware/auth');
const { verifyRecaptcha, CAPTCHA_ERROR } = require('../security/recaptcha');
const guard = require('../security/loginGuard');
const { triggerHoneytoken } = require('../security/honeytoken');
const { logEvent } = require('../security/events');
const config = require('../config');

const router = express.Router();

const LOGIN_ERROR = 'Login lub hasło niepoprawne';
const DAY_MS = 24 * 60 * 60 * 1000;

const retryAfterSec = (until) => Math.max(1, Math.ceil((until - Date.now()) / 1000));

function accountLocked(res, until) {
  res.set('Retry-After', String(retryAfterSec(until)));
  return res.status(423).json({
    error: 'Konto zostało tymczasowo zablokowane z powodu zbyt wielu nieudanych prób logowania.',
    lockedUntil: until,
  });
}

function ipBlocked(res, until) {
  res.set('Retry-After', String(retryAfterSec(until)));
  return res.status(429).json({
    error: 'Zbyt wiele nieudanych prób logowania z Twojego adresu IP.',
    ipBlocked: true,
    lockedUntil: until,
  });
}

// Nieudana próba z sprawdzonym hasłem: liczy się do limitu konta i limitu IP.
function failLogin(req, res, login, reason) {
  logEvent('login_failed', { ip: req.ip, login, details: reason });
  const ipUntil = guard.registerIpFailure(req.ip);
  const accUntil = guard.registerAccountFailure(login, req.ip);
  if (accUntil) return accountLocked(res, accUntil);
  if (ipUntil) return ipBlocked(res, ipUntil);
  return res.status(401).json({ error: LOGIN_ERROR });
}

router.post('/login', async (req, res) => {
  const login = typeof req.body?.login === 'string' ? req.body.login.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const ip = req.ip;

  // 1. Limit prób z jednego adresu IP (niezależnie od loginu).
  const ipUntil = guard.getIpBlock(ip);
  if (ipUntil) {
    logEvent('ip_blocked_attempt', { ip, login });
    return ipBlocked(res, ipUntil);
  }

  // 2. Pole-pułapka: niewidoczne dla człowieka, wypełniają je boty.
  //    Odpowiadamy jak przy złym haśle – bot nie wie, że został wykryty.
  if (typeof req.body?.website === 'string' && req.body.website !== '') {
    logEvent('honeypot', { ip, login, details: `website="${req.body.website.slice(0, 60)}"` });
    const until = guard.registerIpFailure(ip);
    return until ? ipBlocked(res, until) : res.status(401).json({ error: LOGIN_ERROR });
  }

  if (!login || !password || password.length > MAX_PASSWORD_LENGTH * 4) {
    return res.status(401).json({ error: LOGIN_ERROR });
  }

  const user = db.prepare('SELECT * FROM users WHERE login = ?').get(login);

  // 3. Konto-pułapka (honeytoken): każda próba = incydent, alert Canarytokens.
  if (user && user.is_honeytoken) {
    triggerHoneytoken({ login, ip, userAgent: req.get('user-agent') });
    const until = guard.registerIpFailure(ip);
    return until ? ipBlocked(res, until) : res.status(401).json({ error: LOGIN_ERROR });
  }

  // 4. CAPTCHA – token jednorazowy i ważny ograniczony czas (weryfikacja u Google).
  const captcha = await verifyRecaptcha(req.body?.captchaToken, ip);
  if (!captcha.ok) {
    logEvent('captcha_failed', { ip, login, details: `logowanie: ${captcha.reason}` });
    const until = guard.registerIpFailure(ip);
    if (until) return ipBlocked(res, until);
    return res.status(400).json({ error: CAPTCHA_ERROR, captcha: true });
  }

  // 5. Blokada konta po N błędnych próbach (również dla nieistniejących loginów).
  const lockedUntil = guard.getAccountLock(login);
  if (lockedUntil) {
    logEvent('account_locked_attempt', { ip, login });
    return accountLocked(res, lockedUntil);
  }

  // 6. Hasło. Ten sam komunikat i podobny czas odpowiedzi niezależnie od przyczyny błędu
  //    (brak konta, złe hasło, konto zablokowane, wygasłe hasło jednorazowe).
  if (!user) {
    await verifyDummy(password);
    return failLogin(req, res, login, 'nieznany login');
  }
  const passwordOk = await verifyPassword(user.password_hash, password);
  const otpExpired = user.otp_expires_at !== null && Date.now() > user.otp_expires_at;
  if (!passwordOk || user.is_blocked || otpExpired) {
    return failLogin(req, res, login, !passwordOk ? 'błędne hasło' : user.is_blocked ? 'konto zablokowane przez administratora' : 'wygasłe hasło jednorazowe');
  }

  guard.resetAccount(login);
  logEvent('login_success', { ip, login: user.login });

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
  if (req.user) logEvent('logout', { user: req.user.login, ip: req.ip, details: 'wylogowanie ręczne' });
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
  // Każda nieudana zmiana hasła trafia do dziennika – z powodem, ale nigdy z treścią hasła.
  const fail = (errors, reason, extra = {}) => {
    logEvent('password_change_failed', { user: req.user.login, ip: req.ip, details: reason });
    return res.status(400).json({ errors, ...extra });
  };

  if (typeof newPassword !== 'string' || typeof confirmPassword !== 'string') {
    return fail(['Podaj nowe hasło dwukrotnie.'], 'brak nowego hasła');
  }

  // reCAPTCHA – formularz bez poprawnego tokenu jest odrzucany, zanim sprawdzimy cokolwiek innego.
  const captcha = await verifyRecaptcha(req.body?.captchaToken, req.ip);
  if (!captcha.ok) return fail([CAPTCHA_ERROR], `odrzucona reCAPTCHA (${captcha.reason})`, { captcha: true });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  const forced = !!req.session.mustChangePassword;

  // Zwykła zmiana hasła wymaga starego hasła. Przy wymuszonej zmianie (pierwsze logowanie /
  // wygasłe hasło) użytkownik dopiero co uwierzytelnił się tym hasłem.
  if (!forced) {
    if (typeof oldPassword !== 'string' || !(await verifyPassword(user.password_hash, oldPassword))) {
      return fail(['Stare hasło jest niepoprawne.'], 'niepoprawne stare hasło');
    }
  }

  if (newPassword !== confirmPassword) return fail(['Nowe hasła nie są identyczne.'], 'hasła niezgodne');

  const errors = validatePassword(newPassword, getSettings());
  // „(znaleziono: 1999)” to fragment wpisanego hasła – nie trafia do dziennika.
  if (errors.length) return fail(errors, `niezgodne z polityką: ${errors.map((m) => m.replace(/\s*\(znaleziono:[^)]*\)/, '')).join(' ')}`);

  // Nowe hasło musi różnić się od aktualnego i od wszystkich poprzednich.
  const previous = db.prepare('SELECT password_hash FROM password_history WHERE user_id = ?').all(user.id);
  for (const hash of [user.password_hash, ...previous.map((p) => p.password_hash)]) {
    if (await verifyPassword(hash, newPassword)) {
      return fail(['Nowe hasło musi różnić się od poprzednich haseł.'], 'hasło użyte wcześniej');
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

  logEvent('password_changed', { ip: req.ip, login: user.login, details: forced ? 'wymuszona zmiana' : null });
  req.session.mustChangePassword = false;
  req.session.mustChangeReason = null;
  res.json({ ok: true });
});

// Publiczna konfiguracja dla frontendu (klucz witryny reCAPTCHA nie jest tajny).
router.get('/public-config', (req, res) => {
  res.json({ recaptchaSiteKey: config.recaptcha.siteKey, captchaDisabled: config.captchaDisabled });
});

module.exports = router;
