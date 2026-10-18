// Usuwa bazę danych – przy następnym `npm start` zostanie utworzona od nowa.
const fs = require('node:fs');
const path = require('node:path');

const dataDir = path.join(__dirname, '..', 'data');
for (const f of ['app.db', 'app.db-wal', 'app.db-shm']) {
  fs.rmSync(path.join(dataDir, f), { force: true });
}
console.log('Baza danych usunięta. Uruchom `npm start`, aby utworzyć ją ponownie.');
