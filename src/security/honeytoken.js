// Konto-pułapka: każda próba logowania wywołuje Canarytoken (typ „Web bug / URL token”),
// który wysyła alert e-mailem. Dane o próbie przekazujemy w nagłówku User-Agent –
// Canarytokens pokazuje go w treści alertu.
const config = require('../config');
const { logEvent } = require('./events');

const THROTTLE_MS = 60 * 1000; // max 1 alert na minutę – bot nie zasypie skrzynki
let lastAlert = 0;

function triggerHoneytoken({ login, ip, userAgent }) {
  logEvent('honeytoken', { ip, login, details: `User-Agent: ${String(userAgent || '-').slice(0, 120)}` });

  if (!config.canaryTrapUrl) {
    console.warn('[security] CANARY_TRAP_URL nie jest ustawiony – alert Canarytokens nie został wysłany.');
    return;
  }
  const now = Date.now();
  if (now - lastAlert < THROTTLE_MS) return;
  lastAlert = now;

  const info = `honeytoken-login login=${login} ip=${ip}`.replace(/[^\x20-\x7E]/g, '?').slice(0, 200);
  fetch(config.canaryTrapUrl, { headers: { 'User-Agent': info }, signal: AbortSignal.timeout(5000) })
    .catch((err) => console.warn('[security] Nie udało się wywołać Canarytokena:', err.message));
}

module.exports = { triggerHoneytoken };
