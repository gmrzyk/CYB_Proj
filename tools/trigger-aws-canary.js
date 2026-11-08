#!/usr/bin/env node
// Wywołuje alert Canarytokens typu „AWS keys”: odczytuje klucze z pliku-przynęty
// i wykonuje nieszkodliwe zapytanie AWS STS GetCallerIdentity (podpis AWS Signature V4).
// Tak zachowałby się atakujący, który znalazł plik i sprawdza, czy klucze działają.
//
// Użycie: npm run canary-aws   (domyślnie plik decoy/aws-credentials.bak)
//         node tools/trigger-aws-canary.js <ścieżka-do-pliku>

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const file = path.resolve(process.argv[2] || path.join(__dirname, '..', 'decoy', 'aws-credentials.bak'));
if (!fs.existsSync(file)) {
  console.error(`Brak pliku z kluczami: ${file}`);
  process.exit(1);
}
const ini = fs.readFileSync(file, 'utf8');
const get = (k) => (ini.match(new RegExp(`^\\s*${k}\\s*=\\s*(\\S+)`, 'm')) || [])[1];
const accessKey = get('aws_access_key_id');
const secretKey = get('aws_secret_access_key');
if (!accessKey || !secretKey) {
  console.error('Plik nie zawiera aws_access_key_id / aws_secret_access_key.');
  process.exit(1);
}

const region = 'us-east-1';
const service = 'sts';
const host = 'sts.amazonaws.com';
const body = 'Action=GetCallerIdentity&Version=2011-06-15';
const contentType = 'application/x-www-form-urlencoded; charset=utf-8';

const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, ''); // YYYYMMDDTHHMMSSZ
const dateStamp = amzDate.slice(0, 8);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const hmac = (key, s) => crypto.createHmac('sha256', key).update(s).digest();

const signedHeaders = 'content-type;host;x-amz-date';
const canonicalRequest = ['POST', '/', '', `content-type:${contentType}`, `host:${host}`, `x-amz-date:${amzDate}`, '', signedHeaders, sha256(body)].join('\n');
const scope = `${dateStamp}/${region}/${service}/aws4_request`;
const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n');
const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretKey}`, dateStamp), region), service), 'aws4_request');
const signature = crypto.createHmac('sha256', signingKey).update(stringToSign).digest('hex');

fetch(`https://${host}/`, {
  method: 'POST',
  headers: {
    'Content-Type': contentType,
    'X-Amz-Date': amzDate,
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  },
  body,
})
  .then(async (res) => {
    const text = await res.text();
    const arn = (text.match(/<Arn>([^<]+)<\/Arn>/) || [])[1];
    console.log(`AWS STS odpowiedź: HTTP ${res.status}${arn ? ` – ${arn}` : ''}`);
    console.log('Klucze zostały użyte. Alert Canarytokens przychodzi zwykle po kilku–kilkunastu minutach (CloudTrail).');
  })
  .catch((err) => { console.error('Błąd połączenia z AWS:', err.message); process.exit(1); });
