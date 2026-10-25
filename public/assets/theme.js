// Motyw interfejsu: 'system' (domyślnie, wg ustawień systemu), 'light' albo 'dark'.
// Preferencja zapisywana jest tylko w przeglądarce. Plik ładowany w <head>, żeby nie było mignięcia złym motywem.

const THEME_KEY = 'theme';

function getTheme() {
  try { return localStorage.getItem(THEME_KEY) || 'system'; } catch { return 'system'; }
}

function setTheme(theme) {
  try {
    if (theme === 'system') localStorage.removeItem(THEME_KEY);
    else localStorage.setItem(THEME_KEY, theme);
  } catch { /* brak dostępu do localStorage – motyw działa do odświeżenia strony */ }
  applyTheme(theme);
}

function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}

applyTheme(getTheme());
