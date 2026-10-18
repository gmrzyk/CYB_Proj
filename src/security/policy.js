// Polityka haseł: minimalna długość + reguła z wariantu 9 (włączana przez administratora).

const MAX_PASSWORD_LENGTH = 128;
const YEAR_MIN = 1950;
const YEAR_MAX = 2030;

function charLength(str) {
  return [...str].length; // liczy znaki Unicode, nie jednostki UTF-16
}

function isValidDayMonth(d, m) {
  return m >= 1 && m <= 12 && d >= 1 && d <= 31;
}

// Czy całe hasło jest datą, np. 12.05.1998, 1998-05-12, 12/5/98, 12051998, 19980512, 120598.
function isDate(password) {
  const s = password.trim();
  let m;

  // dzień-miesiąc-rok z separatorem (rok 2 lub 4 cyfry)
  if ((m = s.match(/^(\d{1,2})[.\-/ ](\d{1,2})[.\-/ ](\d{2}|\d{4})$/))) {
    return isValidDayMonth(+m[1], +m[2]);
  }
  // rok-miesiąc-dzień z separatorem
  if ((m = s.match(/^(\d{4})[.\-/ ](\d{1,2})[.\-/ ](\d{1,2})$/))) {
    return isValidDayMonth(+m[3], +m[2]);
  }
  // 8 cyfr: DDMMRRRR lub RRRRMMDD
  if ((m = s.match(/^(\d{2})(\d{2})(\d{4})$/)) && isValidDayMonth(+m[1], +m[2])) return true;
  if ((m = s.match(/^(\d{4})(\d{2})(\d{2})$/)) && isValidDayMonth(+m[3], +m[2])) return true;
  // 6 cyfr: DDMMRR lub RRMMDD
  if ((m = s.match(/^(\d{2})(\d{2})(\d{2})$/))) {
    return isValidDayMonth(+m[1], +m[2]) || isValidDayMonth(+m[3], +m[2]);
  }
  return false;
}

// Czy hasło zawiera rok z zakresu 1950–2030 (dowolne 4 kolejne cyfry).
function findYear(password) {
  for (let i = 0; i + 4 <= password.length; i++) {
    const chunk = password.slice(i, i + 4);
    if (/^\d{4}$/.test(chunk)) {
      const year = Number(chunk);
      if (year >= YEAR_MIN && year <= YEAR_MAX) return year;
    }
  }
  return null;
}

/**
 * Zwraca listę błędów (pustą, gdy hasło spełnia politykę).
 * @param {string} password
 * @param {{minPasswordLength:number, dateRuleEnabled:boolean}} settings
 */
function validatePassword(password, settings) {
  const errors = [];
  const len = charLength(password);

  if (len < settings.minPasswordLength) {
    errors.push(`Hasło musi mieć co najmniej ${settings.minPasswordLength} znaków.`);
  }
  if (len > MAX_PASSWORD_LENGTH) {
    errors.push(`Hasło może mieć najwyżej ${MAX_PASSWORD_LENGTH} znaków.`);
  }
  if (settings.dateRuleEnabled) {
    if (isDate(password)) {
      errors.push('Hasło nie może być datą.');
    }
    const year = findYear(password);
    if (year !== null) {
      errors.push(`Hasło nie może zawierać roku z zakresu ${YEAR_MIN}–${YEAR_MAX} (znaleziono: ${year}).`);
    }
  }
  return errors;
}

function describePolicy(settings) {
  const rules = [`co najmniej ${settings.minPasswordLength} znaków`];
  if (settings.dateRuleEnabled) {
    rules.push(`nie może być datą ani zawierać roku z zakresu ${YEAR_MIN}–${YEAR_MAX}`);
  }
  rules.push('musi różnić się od poprzednich haseł');
  return rules;
}

module.exports = { validatePassword, describePolicy, isDate, findYear, MAX_PASSWORD_LENGTH };
