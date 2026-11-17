// Zadanie dodatkowe modułu 3: alerty Canarytokens przekazywane do aplikacji przez webhook.
// Canarytokens wysyła POST (JSON) na adres podany przy tworzeniu tokenu:
//   https://<publiczny-adres>/api/webhooks/canarytokens/<CANARY_WEBHOOK_SECRET>
// Sekret w ścieżce uwierzytelnia nadawcę (adres jest znany tylko Canarytokens).
const crypto = require('node:crypto');
const express = require('express');
const config = require('../config');
const { logEvent } = require('../security/events');
const { raiseAlert } = require('../security/alerts');

const router = express.Router();

const sameSecret = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

router.post('/webhooks/canarytokens/:secret', express.urlencoded({ extended: false, limit: '50kb' }), (req, res) => {
  if (!sameSecret(req.params.secret, config.canaryWebhookSecret)) {
    logEvent('access_denied', { ip: req.ip, details: 'webhook Canarytokens z niepoprawnym sekretem' });
    return res.status(404).json({ error: 'Nie znaleziono.' }); // nie zdradzamy, że endpoint istnieje
  }

  const b = req.body || {};
  const extra = typeof b.additional_data === 'object' && b.additional_data ? b.additional_data : {};
  const srcIp = b.src_ip || b.src_data?.src_ip || '';
  const userAgent = extra.useragent || extra.user_agent || b.useragent || '';
  const parts = [
    `token: ${b.memo || '(bez opisu)'}`,
    b.channel ? `kanał: ${b.channel}` : null,
    b.time ? `czas zdarzenia: ${b.time}` : null,
    extra.eventName ? `zdarzenie AWS: ${extra.eventName}` : null,
    userAgent ? `User-Agent: ${userAgent}` : null,
  ].filter(Boolean);

  logEvent('canary_webhook', { ip: srcIp, details: parts.join('; ') });
  raiseAlert('canarytokens', 'krytyczny', { ip: srcIp, description: `Wyzwolono Canarytoken – ${parts.join('; ')}` });
  res.json({ ok: true });
});

module.exports = router;
