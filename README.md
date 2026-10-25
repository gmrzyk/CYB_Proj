# Moduł 1 – Identyfikacja, uwierzytelnianie i autoryzacja (wariant 9)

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

## Struktura

```
src/
  server.js              konfiguracja Express, sesje, trasy stron
  db.js                  schemat bazy, ustawienia
  seed.js                role, uprawnienia, konto ADMIN, 8 użytkowników testowych
  reset-db.js            usunięcie bazy
  security/passwords.js  Argon2id, hasło jednorazowe
  security/policy.js     polityka haseł (długość, reguła wariantu 9)
  middleware/auth.js     sesja, timeout bezczynności, RBAC (403)
  routes/                API: auth, users, settings, documents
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
