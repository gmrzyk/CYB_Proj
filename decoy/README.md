# Pliki-przynęty (Canarytokens)

`aws-credentials.bak` – klucze AWS wygenerowane jako Canarytoken (https://canarytokens.org → *AWS keys*),
zapisane w formacie pliku `~/.aws/credentials`:

```
[default]
aws_access_key_id = AKIA...
aws_secret_access_key = ...
region = us-east-1
```

Plik udaje zapomnianą kopię konfiguracji na serwerze. Nikt uprawniony go nie używa – każde użycie kluczy
(np. przez atakującego, który dostał się do serwera) wysyła alert e-mail. Test: `npm run canary-aws`.

Plik jest w `.gitignore`: klucze nie trafiają do publicznego repozytorium (GitHub blokuje push z kluczami AWS,
a boty skanujące GitHub wywoływałyby alerty bez udziału atakującego aplikację).
