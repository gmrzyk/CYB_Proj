// Konfiguracja marki – jedyne miejsce, które trzeba zmienić, aby dopasować wygląd do własnego projektu/firmy.
// Plik ładowany jest w <head> każdej strony, więc kolor akcentu ustawia się przed pierwszym rysowaniem strony.

const BRAND = {
  name: 'Vaultly',
  company: 'Vaultly sp. z o.o.',
  // Odcień koloru akcentu (0–360), np. 165 morski, 220 niebieski, 265 indygo, 300 fioletowy, 25 pomarańczowy, 145 zielony.
  hue: 265,
  headline: 'Dostęp do zasobów firmy – prosto i bezpiecznie.',
  tagline: 'Jedno miejsce dla zespołu: dokumenty, role i uprawnienia pod pełną kontrolą.',
  features: [
    'Role i uprawnienia sprawdzane po stronie serwera',
    'Hasła chronione algorytmem Argon2id',
    'Automatyczne wylogowanie po bezczynności',
  ],
  // Własne logo: kod <svg>…</svg> albo ścieżka do pliku, np. '/assets/logo.svg'. null = logo domyślne.
  logo: null,
};

document.documentElement.style.setProperty('--hue', BRAND.hue);

function brandLogo() {
  if (BRAND.logo) return BRAND.logo.trim().startsWith('<') ? BRAND.logo : `<img src="${BRAND.logo}" alt="">`;
  return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M12 3 19.5 7.25v9.5L12 21l-7.5-4.25v-9.5Z"/><path d="m8.5 10.5 3.5 2 3.5-2M12 12.5V17"/></svg>';
}

// Wypełnia elementy oznaczone data-brand="name|company|headline|tagline|features|logo|year".
function applyBrand(root = document) {
  root.querySelectorAll('[data-brand]').forEach((el) => {
    const key = el.dataset.brand;
    if (key === 'logo') el.innerHTML = brandLogo();
    else if (key === 'features') el.innerHTML = BRAND.features.map((f) => `<li>${f}</li>`).join('');
    else if (key === 'year') el.textContent = new Date().getFullYear();
    else el.textContent = BRAND[key] ?? '';
  });
}

document.addEventListener('DOMContentLoaded', () => {
  document.title = document.title ? `${document.title} · ${BRAND.name}` : BRAND.name;
  applyBrand();
});
