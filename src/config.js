// Konfiguracja z pliku .env (wbudowane w Node.js process.loadEnvFile – bez dodatkowych bibliotek).
// Sekrety (klucz reCAPTCHA, adres Canarytokena) nie trafiają do repozytorium – patrz .env.example.
const fs = require('node:fs');
const path = require('node:path');

const ENV_FILE = path.join(__dirname, '..', '.env');
if (fs.existsSync(ENV_FILE)) process.loadEnvFile(ENV_FILE);

const env = process.env;

const config = {
  port: Number(env.PORT) || 3000,
  sessionSecret: env.SESSION_SECRET || null,
  production: env.NODE_ENV === 'production',

  recaptcha: {
    siteKey: env.RECAPTCHA_SITE_KEY || null,
    secretKey: env.RECAPTCHA_SECRET_KEY || null,
    // Token reCAPTCHA jest ważny 2 min (limit Google); dodatkowo sprawdzamy to sami.
    maxTokenAgeMs: 2 * 60 * 1000,
  },

  // Tylko do testów (skrypt bota): symuluje atakującego, który rozwiązuje CAPTCHA.
  // Ignorowane w trybie produkcyjnym.
  captchaDisabled: env.CAPTCHA_DISABLED === '1' && env.NODE_ENV !== 'production',

  // Adres Canarytokena (typ „Web bug / URL token”) wywoływany przy próbie użycia konta-pułapki.
  canaryTrapUrl: env.CANARY_TRAP_URL || null,

  // Czas blokady konta / adresu IP – wymaganie modułu 2: 15 minut.
  lockoutMs: 15 * 60 * 1000,
};

module.exports = config;
