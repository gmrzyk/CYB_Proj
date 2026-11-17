const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const session = require('express-session');

const config = require('./config');
require('./db');
const { seedIfEmpty, ensureModule2Data } = require('./seed');
const { loadUser, requireAuth, protect } = require('./middleware/auth');
const { logEvent } = require('./security/events');
const { raiseAlert } = require('./security/alerts'); // rejestruje reguły detekcji

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '50kb' }));

app.use(
  session({
    name: 'sid',
    secret: config.sessionSecret || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
      httpOnly: true,      // niedostępne dla JavaScriptu
      sameSite: 'strict',  // ochrona przed CSRF
      secure: config.production,
      maxAge: 24 * 60 * 60 * 1000, // górny limit; bezczynność sprawdza loadUser
    },
  })
);
app.use(loadUser);

// Zasoby statyczne (CSS/JS) – bez danych, dostępne publicznie.
app.use('/assets', express.static(path.join(PUBLIC_DIR, 'assets')));

// --- API ---
app.use('/api', require('./routes/auth'));
app.use('/api', require('./routes/users'));
app.use('/api', require('./routes/settings'));
app.use('/api', require('./routes/documents'));
app.use('/api', require('./routes/webhooks'));
app.use('/api', (req, res) => res.status(404).json({ error: 'Nie znaleziono.' }));

// --- Strony (dostęp sprawdzany po stronie serwera) ---
const page = (name) => (req, res) => res.sendFile(path.join(PUBLIC_DIR, `${name}.html`));

app.get('/', (req, res) => res.redirect(req.user ? '/dashboard' : '/login'));
app.get('/login', (req, res, next) => (req.user ? res.redirect('/dashboard') : next()), page('login'));
app.get('/change-password', requireAuth, page('change-password'));
app.get('/dashboard', ...protect(), page('dashboard'));
app.get('/account', ...protect(), page('account'));
app.get('/admin', ...protect('users.view'), page('admin'));
app.get('/documents', ...protect('documents.read'), page('documents'));
app.get('/events', ...protect('events.view'), page('events'));

app.use((req, res) => res.status(404).send('404 – nie znaleziono'));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Błąd serwera.' });
});

function startupWarnings() {
  if (config.captchaDisabled) {
    console.warn('!'.repeat(60));
    console.warn('UWAGA: CAPTCHA_DISABLED=1 – serwer NIE wymaga reCAPTCHA (tryb testów skryptu bota).');
    console.warn('!'.repeat(60));
  } else if (!config.recaptcha.siteKey || !config.recaptcha.secretKey) {
    console.warn('UWAGA: brak kluczy reCAPTCHA w pliku .env – logowanie i zmiana hasła będą odrzucane.');
  }
  if (!config.canaryTrapUrl) console.warn('UWAGA: brak CANARY_TRAP_URL w .env – konto-pułapka nie wyśle alertu e-mail.');
}

seedIfEmpty()
  .then(ensureModule2Data)
  .then(() => {
    app.listen(config.port, () => {
      console.log(`Aplikacja działa: http://localhost:${config.port}`);
      startupWarnings();
      logEvent('system_start', { details: `port ${config.port}${config.captchaDisabled ? ', CAPTCHA WYŁĄCZONA' : ''}` });
      // Reguła wariantu 9: uruchomienie z wyłączoną CAPTCHA to osłabienie ochrony.
      if (config.captchaDisabled) {
        raiseAlert('oslabienie-ustawien-ochrony', 'wysoki', { description: 'Aplikację uruchomiono z wyłączoną CAPTCHA (CAPTCHA_DISABLED=1)' });
      }
    });
  });
