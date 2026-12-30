# ThreatIntelligence 4.0.0

Gem za odbrambenu proveru reputacije indikatora. Radi kao Ruby biblioteka,
CLI alat ili Rails Engine. Nepoznat rezultat zahteva dodatnu proveru.
Odsustvo lokalnog upozorenja ne potvrđuje bezbednost URL-a.

## Instalacija

Sa [GitHub izdanja](https://github.com/alekpopovic/threat_Intelligence/releases/tag/v4.0.0)
preuzmite gem i datoteku SHA256SUMS u prazan direktorijum.

```sh
sha256sum --ignore-missing --check SHA256SUMS
gem install ./threat_Intelligence-4.0.0.gem --no-document
threat_intelligence check example.org --offline
```

## Lokalni prikaz

Uz instalirane Rails, rackup, Puma i sqlite3 pokrenite
`TI_DEMO_RECORDS=1 threat_intelligence_dashboard`. Otvorite
`http://127.0.0.1:18781/intel/`. Demo koristi privremene podatke.
Za trajne podatke montirajte Engine u svojoj aplikaciji.

## Rails aplikacija

1. Napravite rezervnu kopiju baze. U Gemfile uključite gem sa
   `require: "threat_intelligence/engine"`.
2. Pokrenite `bin/rails generate threat_intelligence:install --skip` pa
   `bin/rails db:migrate`. Proverite prethodno prilagođene inicijalizatore.
3. U `config/initializers/threat_intelligence.rb` povežite pristup sa prijavom
   i dozvolama korisnika. Podrazumevano je pristup odbijen. Vrednost `true`
   daje puna prava. Za više organizacija koristite identitet iz sesije.
4. Pokrenite `TI_ORGANIZATION=default bin/rails threat_intelligence:doctor`
   i proverite rutu `/intel` sa korisnikom koji ima dozvolu i bez nje.

U prikazu Alerts dodelite odgovornu osobu, rok i prioritet. Potvrđene
ishode unosite odvojeno od prvobitne procene. Beleške se čuvaju doslovno,
pa izostavite poverljive podatke. Za pokretanje spoljnih servisa, obradu
podataka i povratak na raniju verziju pogledajte [detaljan vodič](README.md).
