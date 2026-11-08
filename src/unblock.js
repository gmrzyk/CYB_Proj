// Zdejmuje wszystkie blokady logowania (konta i adresy IP) – przydatne po teście skryptem bota,
// który blokuje także localhost. Uruchomienie: npm run unblock
require('./config');
const { db } = require('./db');

const acc = db.prepare('DELETE FROM account_lockouts').run().changes;
const ip = db.prepare('DELETE FROM ip_limits').run().changes;
console.log(`Usunięto liczniki/blokady: konta – ${acc}, adresy IP – ${ip}.`);
