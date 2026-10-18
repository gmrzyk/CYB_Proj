// Hashowanie haseł (Argon2id, sól generowana przez bibliotekę) i hasła jednorazowe.
const crypto = require('node:crypto');
const argon2 = require('argon2');

// Parametry zgodne z OWASP Password Storage Cheat Sheet (Argon2id, m=19 MiB, t=2, p=1).
const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
};

function hashPassword(password) {
  return argon2.hash(password, ARGON2_OPTIONS);
}

async function verifyPassword(hash, password) {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

// Hash „atrapa” – weryfikowany, gdy login nie istnieje, by czas odpowiedzi
// nie zdradzał istnienia konta.
let dummyHashPromise;
function verifyDummy(password) {
  dummyHashPromise ??= hashPassword(crypto.randomBytes(32).toString('hex'));
  return dummyHashPromise.then((h) => verifyPassword(h, password));
}

// Wariant 9: 12 znaków bez znaków mylących (0/O, 1/l/I), ważne 24 h.
const OTP_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const OTP_LENGTH = 12;
const OTP_VALIDITY_MS = 24 * 60 * 60 * 1000;

function generateOneTimePassword() {
  let out = '';
  for (let i = 0; i < OTP_LENGTH; i++) {
    out += OTP_ALPHABET[crypto.randomInt(OTP_ALPHABET.length)];
  }
  return out;
}

module.exports = {
  hashPassword,
  verifyPassword,
  verifyDummy,
  generateOneTimePassword,
  OTP_VALIDITY_MS,
};
