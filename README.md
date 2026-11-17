# Cyberbezpieczeństwo – projekt (wariant 9)

- **Moduł 1** – identyfikacja, uwierzytelnianie i autoryzacja
- **Moduł 2** – zabezpieczenia przed botami, ruchem automatycznym i wyciekiem danych
- **Moduł 3** – monitorowanie i rejestrowanie zdarzeń bezpieczeństwa

Aplikacja webowa: Node.js + Express (backend), HTML/CSS/JavaScript (frontend), SQLite (wbudowany `node:sqlite`).

## Wariant 9

| Parametr | Wartość |
|---|---|
| Minimalna długość hasła (domyślna) | 15 |
| Dodatkowa reguła polityki (włączana przez admina) | hasło nie może być datą ani zawierać roku z zakresu 1950–2030 |
| Liczba użytkowników testowych | 8 |
| Role | Administrator, Audytor, Redaktor, Czytelnik |
| Hasło jednorazowe | 12 znaków bez znaków mylących (0/O, 1/l/I), ważne 24 h |

## Uruchomienie

Wymagany Node.js 24 LTS lub nowszy.

```bash
npm install
npm start
```

Przed pierwszym startem skopiuj `.env.example` jako `.env` i uzupełnij klucze (patrz „Moduł 2 – konfiguracja”).
Bez kluczy reCAPTCHA logowanie jest odrzucane (zasada *fail closed*).

Aplikacja: http://localhost:3000

Przy pierwszym uruchomieniu tworzona jest baza `data/app.db`, a w konsoli wypisywane jest
**hasło jednorazowe konta ADMIN** (ważne 24 h, przy pierwszym logowaniu wymuszona zmiana hasła).

Reset bazy (usuwa wszystkie dane, przy kolejnym `npm start` baza tworzona jest od nowa):

```bash
npm run reset-db
```

## Wygląd i marka

Interfejs jest szablonem: nazwę, kolor i teksty marki zmienia się w jednym pliku
`public/assets/brand.js` (obiekt `BRAND`):

| Pole | Znaczenie |
|---|---|
| `name`, `company` | nazwa produktu i firmy (logo, tytuły kart, stopka logowania) |
| `hue` | odcień koloru akcentu 0–360 – cała paleta (jasna i ciemna) jest z niego wyliczana |
| `headline`, `tagline`, `features` | teksty panelu marki na stronie logowania |
| `logo` | własne logo: kod `<svg>` albo ścieżka do pliku, `null` = logo domyślne |

Motyw jasny/ciemny dobierany jest według ustawień systemu; użytkownik może go zmienić w „Moje konto” (zapis w przeglądarce, `public/assets/theme.js`).

## Konta testowe

| Login | Rola | Hasło |
|---|---|---|
| ADMIN | Administrator | jednorazowe – wypisywane w konsoli |
| audytor1, audytor2 | Audytor | `<login>-haslo-testowe` |
| redaktor1, redaktor2, redaktor3 | Redaktor | `<login>-haslo-testowe` |
| czytelnik1, czytelnik2, czytelnik3 | Czytelnik | `<login>-haslo-testowe` |

np. `redaktor1` / `redaktor1-haslo-testowe`. Hasła wyłącznie do testów.

## Macierz uprawnień (RBAC)

| Uprawnienie | Administrator | Audytor | Redaktor | Czytelnik |
|---|:-:|:-:|:-:|:-:|
| `users.view` – podgląd użytkowników | ✔ | ✔ | | |
| `users.manage` – dodawanie, edycja, blokowanie, usuwanie, reset hasła | ✔ | | | |
| `settings.view` – podgląd ustawień bezpieczeństwa | ✔ | ✔ | | |
| `settings.manage` – zmiana ustawień bezpieczeństwa | ✔ | | | |
| `documents.read` – odczyt dokumentów | ✔ | ✔ | ✔ | ✔ |
| `documents.write` – tworzenie, edycja, usuwanie dokumentów | | | ✔ | |
| `events.view` – podgląd i eksport dziennika zdarzeń | ✔ | ✔ | | |
| `events.verify` – weryfikacja integralności dziennika (moduł 3) | ✔ | | | |

Podgląd własnego konta (strona „Moje konto”), zmiana własnego hasła i wylogowanie – każdy zalogowany użytkownik.
Audytor ma dostęp wyłącznie do odczytu. Rola Administrator jest zarezerwowana dla stałego konta ADMIN
(nie można jej nadać innym, konta ADMIN nie można usunąć ani zablokować).

## Bezpieczeństwo – najważniejsze decyzje

- Hasła: **Argon2id** (biblioteka `argon2`, parametry wg OWASP: m=19 MiB, t=2, p=1), sól generowana
  losowo dla każdego hasła i zapisana w hashu (format PHC).
- Błąd logowania zawsze: „Login lub hasło niepoprawne” – również dla nieistniejącego loginu,
  zablokowanego konta i wygasłego hasła jednorazowego. Dla nieistniejącego loginu weryfikowany jest
  hash-atrapa, by czas odpowiedzi nie zdradzał istnienia konta.
- Historia haseł (`password_history`) – nowe hasło musi różnić się od wszystkich poprzednich.
- Hasło jednorazowe: `crypto.randomInt` (CSPRNG), przechowywane jako hash Argon2id z datą wygaśnięcia.
- Sesja: `express-session`, ciasteczko `HttpOnly` + `SameSite=Strict`, nowy identyfikator sesji po
  zalogowaniu, unieważnienie przy wylogowaniu i po przekroczeniu czasu bezczynności (sprawdzane na serwerze).
- Autoryzacja sprawdzana na serwerze dla każdej strony i każdego endpointu API – brak uprawnienia
  zwraca **HTTP 403**. Ukrywanie przycisków w interfejsie jest tylko wygodą.

## Moduł 2 – zabezpieczenia przed botami

| Zabezpieczenie | Działanie |
|---|---|
| Limit błędnych logowań | Po N błędnych próbach (N ustala administrator, domyślnie 5) konto blokowane na 15 min; ekran logowania odlicza pozostały czas (HTTP 423). Licznik działa także dla nieistniejących loginów – blokada nie zdradza, czy konto istnieje. Administrator może zdjąć blokadę. |
| Limit prób z jednego IP | Po M nieudanych próbach z jednego adresu w ciągu 15 min (domyślnie 20) adres blokowany na 15 min niezależnie od loginu (HTTP 429) – ochrona przed password spraying. |
| reCAPTCHA przy logowaniu i zmianie hasła | Google reCAPTCHA v2, token weryfikowany na serwerze (`siteverify`). Token jest jednorazowy i ważny 2 min (dodatkowo sprawdzamy `challenge_ts`). Żądanie bez poprawnego tokenu – HTTP 400. |
| Pułapka na boty (honeypot) | Ukryte pole `website` w formularzu logowania. Wypełnienie = bot; odpowiedź jak przy złym haśle, zdarzenie w dzienniku. |
| Konto-pułapka (honeytoken) | Konto `administrator` – nikt go nie używa; każda próba logowania wywołuje Canarytoken (alert e-mail). |
| Klucze AWS (Canarytoken) | Plik-przynęta `decoy/aws-credentials.bak` z kluczami-pułapkami; ich użycie wysyła alert. |
| Dziennik zdarzeń | Wszystkie powyższe zdarzenia trafiają do tabeli `security_events`; Audytor przegląda je na stronie „Dziennik zdarzeń”. |

### Moduł 2 – konfiguracja (plik `.env`)

1. **reCAPTCHA** – na https://www.google.com/recaptcha/admin utwórz klucz typu *reCAPTCHA v2 → „Nie jestem robotem”*,
   domena `localhost`. Wpisz `RECAPTCHA_SITE_KEY` i `RECAPTCHA_SECRET_KEY`.
   Do szybkiego testu można użyć oficjalnych kluczy testowych Google (podane w `.env.example`) –
   każdy token przechodzi, a widżet pokazuje ostrzeżenie o trybie testowym.
2. **Konto-pułapka** – na https://canarytokens.org utwórz token *Web bug / URL token* i wpisz jego adres
   w `CANARY_TRAP_URL`.
3. **Klucze AWS** – na https://canarytokens.org utwórz token *AWS keys* i zapisz go jako `decoy/aws-credentials.bak`
   (format pliku `~/.aws/credentials`). Alert wywołasz poleceniem `npm run canary-aws`.

### Moduł 2 – skrypty

| Polecenie | Działanie |
|---|---|
| `npm run bot-test` | Symulacja bota (honeypot, konto-pułapka, brute force, credential stuffing, password spraying) i zestawienie, które zabezpieczenia zadziałały. Tylko dla aplikacji na localhost. |
| `npm run unblock` | Zdejmuje wszystkie blokady logowania (test bota blokuje także localhost). |
| `npm run canary-aws` | Używa kluczy z pliku-przynęty (AWS STS `GetCallerIdentity`) – wywołuje alert Canarytokens. |

Aby w teście bota pokazać także blokadę konta (bot, który „rozwiązał” CAPTCHA), uruchom serwer z `CAPTCHA_DISABLED=1`
(działa tylko poza trybem produkcyjnym) i ponownie `npm run bot-test`.

## Moduł 3 – dziennik zdarzeń (wariant 9)

| Element | Realizacja |
|---|---|
| Format | plik CSV `data/security-log.csv`: `seq, timestamp_utc, user, ip, action, description, result, hmac` (czas w UTC) |
| Integralność | HMAC-SHA256 każdego wpisu z kluczem `LOG_HMAC_KEY` z pliku `.env` (kolumna `hmac`); numer `seq` objęty podpisem, numer ostatniego wpisu zapisany w bazie – wykrywane są zmiany, usunięcia (luki) i obcięcie końca pliku |
| Ochrona | tylko dopisywanie; brak jakiejkolwiek operacji edycji/usuwania wpisów i brak opcji wyłączenia rejestrowania; eksport i weryfikacja też trafiają do dziennika |
| Log injection | usuwanie znaków nowej linii i sterujących, apostrof przed `= + - @` (formuły w arkuszu), limit długości pól |
| Przeglądarka logów | strona „Dziennik zdarzeń” – filtry: użytkownik, zakres dat (UTC), typ; eksport do CSV; weryfikacja integralności (tylko Administrator) |
| Alert 1 | ≥ 5 nieudanych logowań na jedno konto w ciągu 5 min |
| Alert 2 (wariant 9) | zmiana ustawień osłabiająca ochronę (krótsze hasła, wyłączona reguła wariantu, dłuższa sesja, wyższe limity prób, start z `CAPTCHA_DISABLED=1`) |
| Kanał alertu (wariant 9) | osobny plik `data/alerts.csv` + wpis `alert` w dzienniku |
| Zadanie dodatkowe | webhook Canarytokens → `POST /api/webhooks/canarytokens/<CANARY_WEBHOOK_SECRET>` → wpis w dzienniku + alert |

Rejestrowane zdarzenia: start aplikacji, logowanie (udane/nieudane), wylogowanie (ręczne i po bezczynności), blokady konta i IP,
odrzucona CAPTCHA, honeypot, konto-pułapka, zmiana hasła (udana/nieudana), odmowy dostępu (403), tworzenie / edycja / zmiana roli /
blokowanie / odblokowanie / usuwanie użytkowników, reset hasła, zdjęcie blokady, zmiany ustawień, odrzucone operacje administracyjne,
eksport i weryfikacja dziennika, alerty. W dzienniku nigdy nie są zapisywane hasła (także błędne), tokeny ani klucze.

Pierwsze uruchomienie po aktualizacji przenosi zdarzenia z modułu 2 (tabela `security_events`) do pliku CSV.

**Demonstracja integralności:** otwórz `data/security-log.csv` w Notatniku, zmień opis dowolnego wpisu albo usuń
całą linię, zapisz – „Weryfikuj integralność” wskaże numery zmienionych i usuniętych wpisów.

### Webhook Canarytokens (zadanie dodatkowe)

Canarytokens musi mieć dostęp do aplikacji z internetu – służy do tego darmowy tunel Cloudflare (bez konta):

```bash
winget install --id Cloudflare.cloudflared
cloudflared tunnel --url http://localhost:3000
```

Tunel wypisze adres `https://<losowa-nazwa>.trycloudflare.com`. Przy tworzeniu Canarytokena podaj jako *webhook*:
`https://<losowa-nazwa>.trycloudflare.com/api/webhooks/canarytokens/<CANARY_WEBHOOK_SECRET z .env>`.
Adres tunelu zmienia się przy każdym uruchomieniu `cloudflared`.

## Struktura

```
src/
  server.js              konfiguracja Express, sesje, trasy stron
  db.js                  schemat bazy, ustawienia
  seed.js                role, uprawnienia, konto ADMIN, 8 użytkowników testowych
  reset-db.js            usunięcie bazy
  unblock.js             zdjęcie blokad logowania (konta i IP)
  config.js              konfiguracja z pliku .env
  security/passwords.js  Argon2id, hasło jednorazowe
  security/policy.js     polityka haseł (długość, reguła wariantu 9)
  security/recaptcha.js  weryfikacja tokenu reCAPTCHA
  security/loginGuard.js limity prób: blokada konta i adresu IP
  security/honeytoken.js konto-pułapka → Canarytoken
  security/events.js     rejestrowanie zdarzeń (typy, wynik) – moduł 3
  security/auditLog.js   dziennik CSV + HMAC-SHA256, filtrowanie, eksport, weryfikacja
  security/alerts.js     reguły detekcji, plik alertów
  routes/webhooks.js     webhook Canarytokens
  middleware/auth.js     sesja, timeout bezczynności, RBAC (403)
  routes/                API: auth, users, settings (+ dziennik, blokady IP), documents
tools/
  bot-test.js            skrypt symulujący bota
  trigger-aws-canary.js  użycie kluczy z pliku-przynęty (alert Canarytokens)
decoy/                   pliki-przynęty (Canarytokens)
public/                  strony HTML + assets (CSS, JS, brand.js – konfiguracja marki)
```

## Schemat bazy

- `users` (id, login, full_name, password_hash, role_id, is_blocked, is_system, must_change_password,
  otp_expires_at, password_changed_at, created_at)
- `password_history` (id, user_id, password_hash, created_at)
- `roles` (id, name)
- `permissions` (id, name, description)
- `role_permissions` (role_id, permission_id)
- `settings` (key, value) – min. długość hasła, reguła wariantu 9, ważność hasła w dniach, czas bezczynności sesji
- `documents` (id, title, content, author_id, created_at, updated_at)
- moduł 2: kolumna `users.is_honeytoken`; `account_lockouts` (login, failed_count, locked_until);
  `ip_limits` (ip, failed_count, window_start, blocked_until); `security_events` (id, created_at, type, ip, login, details);
  w `settings` – limity prób (`max_failed_logins`, `ip_max_failed_logins`)
