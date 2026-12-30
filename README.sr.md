![ThreatIntelligence](brand/banner.png)

[Dokumentacija](https://www.alekpopovic.com/threat_Intelligence/) · [Wiki](https://github.com/alekpopovic/threat_Intelligence/wiki) · [English](README.md)

# ThreatIntelligence 4.0.0

Gem za odbrambenu proveru reputacije indikatora. Radi kao Ruby biblioteka,
CLI alat ili Rails Engine. Nepoznat rezultat zahteva dodatnu proveru.
Odsustvo lokalnog upozorenja ne potvrđuje bezbednost URL-a.

## Instalacija

Za Ruby 3.2 ili noviji instalirajte gem sa [RubyGems.org](https://rubygems.org/gems/threat_intelligence).

```sh
gem install threat_intelligence -v 4.0.0
threat_intelligence check example.org --offline
```

U Gemfile dodajte `gem "threat_intelligence", "~> 4.0"`. Ako koristite
[GitHub Packages](https://github.com/users/alekpopovic/packages/rubygems/package/threat_intelligence),
[podesite Bundler i pristup registru](guide/Manual.md#installation). Oba registra
nude identične pakete pod imenom `threat_intelligence`.

### Ručna instalacija sa GitHub izdanja

Originalni paketi zadržavaju ime `threat_Intelligence`. Sadržaj gema je isti,
ali se metapodaci i SHA-256 razlikuju od paketa u registrima.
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

![Prikaz Rails aplikacije](guide/dashboard.png)

1. Napravite rezervnu kopiju baze. Za Rails Engine u Gemfile koristite
   `gem "threat_intelligence", "~> 4.0", require: "threat_intelligence/engine"`.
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
podataka i povratak na raniju verziju pogledajte [detaljan vodič](guide/Manual.md).
