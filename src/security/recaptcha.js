// Weryfikacja tokenu Google reCAPTCHA v2 po stronie serwera.
// Token jest jednorazowy (Google odrzuca ponowne użycie: „timeout-or-duplicate”)
// i ważny ograniczony czas – dodatkowo sprawdzamy jego wiek (challenge_ts).
const config = require('../config');

const VERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';

/**
 * @returns {Promise<{ok: boolean, reason?: string}>}
 */
async function verifyRecaptcha(token, remoteIp) {
  if (config.captchaDisabled) return { ok: true, reason: 'disabled-for-tests' };
  if (typeof token !== 'string' || !token || token.length > 4000) return { ok: false, reason: 'missing-token' };
  if (!config.recaptcha.secretKey) return { ok: false, reason: 'not-configured' }; // fail closed

  let data;
  try {
    const res = await fetch(VERIFY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: config.recaptcha.secretKey, response: token, remoteip: remoteIp || '' }),
      signal: AbortSignal.timeout(5000),
    });
    data = await res.json();
  } catch {
    return { ok: false, reason: 'verify-unavailable' }; // brak odpowiedzi Google = odrzucenie
  }

  if (!data.success) return { ok: false, reason: (data['error-codes'] || ['invalid']).join(',') };

  const issued = Date.parse(data.challenge_ts);
  if (Number.isFinite(issued) && Date.now() - issued > config.recaptcha.maxTokenAgeMs) {
    return { ok: false, reason: 'token-expired' };
  }
  return { ok: true };
}

const CAPTCHA_ERROR = 'Potwierdź, że nie jesteś robotem (reCAPTCHA).';

module.exports = { verifyRecaptcha, CAPTCHA_ERROR };
