// Dane początkowe: role, uprawnienia (RBAC), konto ADMIN, 8 użytkowników testowych, dokumenty.
const { db, transaction } = require('./db');
const { hashPassword, generateOneTimePassword, OTP_VALIDITY_MS } = require('./security/passwords');

const ROLES = ['Administrator', 'Audytor', 'Redaktor', 'Czytelnik'];

const PERMISSIONS = {
  'users.view': 'Podgląd listy użytkowników',
  'users.manage': 'Dodawanie, edycja, blokowanie, usuwanie użytkowników, reset hasła',
  'settings.view': 'Podgląd ustawień bezpieczeństwa',
  'settings.manage': 'Zmiana ustawień bezpieczeństwa (polityka haseł, sesja)',
  'documents.read': 'Odczyt dokumentów',
  'documents.write': 'Tworzenie, edycja i usuwanie dokumentów',
  'events.view': 'Podgląd i eksport dziennika zdarzeń bezpieczeństwa',
  'events.verify': 'Weryfikacja integralności dziennika zdarzeń',
};

// Macierz uprawnień – zasada najmniejszych uprawnień.
// Audytor: wyłącznie odczyt (w tym dziennik zdarzeń).
const ROLE_PERMISSIONS = {
  Administrator: ['users.view', 'users.manage', 'settings.view', 'settings.manage', 'documents.read', 'events.view', 'events.verify'],
  Audytor: ['users.view', 'settings.view', 'documents.read', 'events.view'],
  Redaktor: ['documents.read', 'documents.write'],
  Czytelnik: ['documents.read'],
};

// Użytkownicy testowi (wariant 9: 8 kont). Hasła wyłącznie do testów.
const TEST_USERS = [
  { login: 'audytor1', fullName: 'Anna Audytor', role: 'Audytor', password: 'audytor1-haslo-testowe' },
  { login: 'audytor2', fullName: 'Adam Audytor', role: 'Audytor', password: 'audytor2-haslo-testowe' },
  { login: 'redaktor1', fullName: 'Robert Redaktor', role: 'Redaktor', password: 'redaktor1-haslo-testowe' },
  { login: 'redaktor2', fullName: 'Renata Redaktor', role: 'Redaktor', password: 'redaktor2-haslo-testowe' },
  { login: 'redaktor3', fullName: 'Rafał Redaktor', role: 'Redaktor', password: 'redaktor3-haslo-testowe' },
  { login: 'czytelnik1', fullName: 'Czesław Czytelnik', role: 'Czytelnik', password: 'czytelnik1-haslo-testowe' },
  { login: 'czytelnik2', fullName: 'Celina Czytelnik', role: 'Czytelnik', password: 'czytelnik2-haslo-testowe' },
  { login: 'czytelnik3', fullName: 'Cezary Czytelnik', role: 'Czytelnik', password: 'czytelnik3-haslo-testowe' },
];

async function seedIfEmpty() {
  const { n } = db.prepare('SELECT COUNT(*) AS n FROM users').get();
  if (n > 0) return;

  const now = Date.now();
  const adminOtp = generateOneTimePassword();
  const adminHash = await hashPassword(adminOtp);
  const testHashes = await Promise.all(TEST_USERS.map((u) => hashPassword(u.password)));

  transaction(() => {
    const insRole = db.prepare('INSERT INTO roles (name) VALUES (?)');
    for (const r of ROLES) insRole.run(r);

    const insPerm = db.prepare('INSERT INTO permissions (name, description) VALUES (?, ?)');
    for (const [name, desc] of Object.entries(PERMISSIONS)) insPerm.run(name, desc);

    const insRP = db.prepare(
      `INSERT INTO role_permissions (role_id, permission_id)
       SELECT r.id, p.id FROM roles r, permissions p WHERE r.name = ? AND p.name = ?`
    );
    for (const [role, perms] of Object.entries(ROLE_PERMISSIONS)) {
      for (const p of perms) insRP.run(role, p);
    }

    const roleId = (name) => db.prepare('SELECT id FROM roles WHERE name = ?').get(name).id;
    const insUser = db.prepare(
      `INSERT INTO users (login, full_name, password_hash, role_id, is_system, must_change_password,
                          otp_expires_at, password_changed_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const insHist = db.prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)');

    // Stałe konto ADMIN – startuje z hasłem jednorazowym, wymuszona zmiana przy pierwszym logowaniu.
    insUser.run('ADMIN', 'Administrator systemu', adminHash, roleId('Administrator'), 1, 1, now + OTP_VALIDITY_MS, now, now);

    TEST_USERS.forEach((u, i) => {
      const { lastInsertRowid } = insUser.run(u.login, u.fullName, testHashes[i], roleId(u.role), 0, 0, null, now, now);
      insHist.run(lastInsertRowid, testHashes[i], now);
    });

    const insDoc = db.prepare(
      'INSERT INTO documents (title, content, author_id, created_at, updated_at) VALUES (?, ?, NULL, ?, ?)'
    );
    insDoc.run('Regulamin', 'Przykładowy dokument do testowania uprawnień odczytu.', now, now);
    insDoc.run('Instrukcja', 'Redaktor może edytować ten dokument, Czytelnik i Audytor tylko go czytają.', now, now);
  });

  console.log('='.repeat(60));
  console.log('Utworzono bazę danych.');
  console.log(`Konto ADMIN – hasło jednorazowe (ważne 24 h): ${adminOtp}`);
  console.log('Przy pierwszym logowaniu wymagana będzie zmiana hasła.');
  console.log('='.repeat(60));
}

// Konto-pułapka (honeytoken): wygląda jak konto administracyjne, nikt uprawniony go nie używa,
// a każda próba logowania na nie wyzwala alert Canarytokens.
const HONEYTOKEN_LOGIN = 'administrator';

// Uzupełnia bazę z modułu 1 o dane modułu 2 (idempotentnie – bezpieczne przy każdym starcie).
async function ensureModule2Data() {
  const insPerm = db.prepare('INSERT OR IGNORE INTO permissions (name, description) VALUES (?, ?)');
  const insRP = db.prepare(
    `INSERT OR IGNORE INTO role_permissions (role_id, permission_id)
     SELECT r.id, p.id FROM roles r, permissions p WHERE r.name = ? AND p.name = ?`
  );
  transaction(() => {
    for (const [name, desc] of Object.entries(PERMISSIONS)) insPerm.run(name, desc);
    for (const [role, perms] of Object.entries(ROLE_PERMISSIONS)) for (const p of perms) insRP.run(role, p);
  });

  if (!db.prepare('SELECT 1 FROM users WHERE is_honeytoken = 1').get()) {
    const now = Date.now();
    // Losowe hasło, którego nikt nie zna – logowanie na to konto nigdy się nie powiedzie.
    const hash = await hashPassword(require('node:crypto').randomBytes(32).toString('base64'));
    const roleId = db.prepare("SELECT id FROM roles WHERE name = 'Administrator'").get().id;
    db.prepare(
      `INSERT OR IGNORE INTO users (login, full_name, password_hash, role_id, is_honeytoken, password_changed_at, created_at)
       VALUES (?, ?, ?, ?, 1, ?, ?)`
    ).run(HONEYTOKEN_LOGIN, 'Administrator (konto serwisowe)', hash, roleId, now, now);
  }
}

module.exports = { seedIfEmpty, ensureModule2Data, TEST_USERS, HONEYTOKEN_LOGIN };
