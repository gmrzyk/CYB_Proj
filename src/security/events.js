// Rejestrowanie zdarzeń bezpieczeństwa. Każdy wpis: użytkownik, czas (UTC), IP, akcja, opis, wynik.
// Zapis do dziennika CSV podpisanego HMAC (auditLog.js). Rejestrowania nie da się wyłączyć –
// nie ma takiej opcji w ustawieniach ani w konfiguracji.
// W opisach nigdy nie zapisujemy haseł (także błędnych), tokenów sesji ani kluczy.
const auditLog = require('./auditLog');

// typ zdarzenia -> [etykieta, domyślny wynik]
const TYPES = {
  system_start: ['Uruchomienie aplikacji', 'sukces'],
  login_success: ['Udane logowanie', 'sukces'],
  logout: ['Wylogowanie', 'sukces'],
  session_expired: ['Wylogowanie po bezczynności', 'sukces'],
  login_failed: ['Nieudane logowanie', 'błąd'],
  account_locked: ['Blokada konta (limit prób)', 'błąd'],
  account_locked_attempt: ['Próba logowania na zablokowane konto', 'błąd'],
  ip_blocked: ['Blokada adresu IP (limit prób)', 'błąd'],
  ip_blocked_attempt: ['Próba logowania z zablokowanego IP', 'błąd'],
  captcha_failed: ['Odrzucona weryfikacja CAPTCHA', 'błąd'],
  honeypot: ['Wypełnione pole-pułapka (bot)', 'błąd'],
  honeytoken: ['Użycie konta-pułapki (honeytoken)', 'błąd'],
  password_changed: ['Zmiana hasła', 'sukces'],
  password_change_failed: ['Nieudana zmiana hasła', 'błąd'],
  access_denied: ['Odmowa dostępu (403)', 'błąd'],
  user_created: ['Utworzenie użytkownika', 'sukces'],
  user_updated: ['Edycja użytkownika', 'sukces'],
  role_changed: ['Zmiana roli użytkownika', 'sukces'],
  user_blocked: ['Zablokowanie użytkownika', 'sukces'],
  user_unblocked: ['Odblokowanie użytkownika', 'sukces'],
  user_deleted: ['Usunięcie użytkownika', 'sukces'],
  password_reset: ['Reset hasła (hasło jednorazowe)', 'sukces'],
  account_unlocked: ['Zdjęcie blokady logowania', 'sukces'],
  ip_blocks_cleared: ['Wyczyszczenie blokad IP', 'sukces'],
  admin_action_failed: ['Odrzucona operacja administracyjna', 'błąd'],
  settings_changed: ['Zmiana ustawień bezpieczeństwa', 'sukces'],
  log_exported: ['Eksport dziennika', 'sukces'],
  log_verified: ['Weryfikacja integralności dziennika', 'sukces'],
  alert: ['ALERT – reguła detekcji', 'sukces'],
  canary_webhook: ['Alert Canarytokens (webhook)', 'sukces'],
};

const EVENT_TYPES = Object.fromEntries(Object.entries(TYPES).map(([k, [label]]) => [k, label]));
const resultFor = (type) => (TYPES[type] ? TYPES[type][1] : 'sukces');

const listeners = [];
const onEvent = (fn) => listeners.push(fn);

/**
 * @param {string} type  akcja (klucz z TYPES)
 * @param {{user?:string, login?:string, ip?:string, details?:string, result?:'sukces'|'błąd'}} o
 *        user – kto wykonał akcję (dla logowania: podany login); login – alias zgodny z modułem 2
 */
function logEvent(type, { user = null, login = null, ip = null, details = null, result = null } = {}) {
  const entry = auditLog.append({
    user: user || login || '',
    ip: ip || '',
    action: type,
    description: details || EVENT_TYPES[type] || type,
    result: result || resultFor(type),
  });
  console.log(`[audit #${entry.seq}] ${type}${entry.user ? ` user=${entry.user}` : ''}${entry.ip ? ` ip=${entry.ip}` : ''} (${entry.result})${details ? ` – ${entry.description}` : ''}`);
  for (const fn of listeners) {
    try { fn(entry); } catch (err) { console.error('[audit] błąd reguły detekcji:', err); }
  }
  return entry;
}

// Inicjalizacja przy wczytaniu modułu – przed pierwszym zapisem (ciągłość numeracji).
auditLog.init(resultFor);

module.exports = { logEvent, onEvent, EVENT_TYPES };
