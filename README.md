[![ThreatIntelligence • Reputation checks for Ruby, Rails and the CLI](brand/banner.png)](https://www.alekpopovic.com/threat_Intelligence/)

<div align="center">

[![Gem version](https://img.shields.io/gem/v/threat_intelligence?color=65f1cf&labelColor=101c34&style=flat-square)](https://rubygems.org/gems/threat_intelligence)
[![Build](https://github.com/alekpopovic/threat_Intelligence/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/alekpopovic/threat_Intelligence/actions/workflows/main.yml)
[![Ruby 3.2+](https://img.shields.io/badge/Ruby-3.2%2B-928aff?labelColor=101c34&style=flat-square)](threat_Intelligence.gemspec)
[![MIT](https://img.shields.io/badge/License-MIT-65f1cf?labelColor=101c34&style=flat-square)](LICENSE.txt)

**[Documentation](https://www.alekpopovic.com/threat_Intelligence/)** · [Wiki](https://github.com/alekpopovic/threat_Intelligence/wiki) · [Manual](guide/Manual.md) · [Releases](https://github.com/alekpopovic/threat_Intelligence/releases) · [Srpski](README.sr.md)

</div>

Check an IP, domain, URL, file hash, sender domain or autonomous system number. Work offline with local rules and feeds, add external providers when appropriate, or review alerts with your team in Rails.

> [!IMPORTANT]
> An unknown result or a URL without warnings still needs review. The default classifier flagged only 8.68% of the phishing URLs it could parse in an [independent evaluation](guide/Manual.md#classifier-regression-data).

## <img src="brand/icons/terminal.svg" width="24" alt=""> First check

```sh
gem install threat_intelligence
threat_intelligence check example.org --offline --summary
```

This works without API keys. With no matching evidence, expect an unknown verdict. To process several indicators in order, try

```sh
printf '%s\n' example.org ::1 AS123 | threat_intelligence bulk --file - --offline --format jsonl
```

[CLI and exports](guide/Manual.md#cli) · [Installation options](guide/Manual.md#installation) · [Upgrade to 4.0](guide/Manual.md#upgrading-to-40)

## <img src="brand/icons/ruby.svg" width="24" alt=""> Ruby API

```ruby
require "threat_intelligence"

config = ThreatIntelligence::Config.new
config.offline = true
config.blocklist = ["blocked.example.org"]

result = ThreatIntelligence.analyze("blocked.example.org", config: config)
p [result.risk_level, result.indicators]
```

[Configuration](guide/Manual.md#ruby-api) · [Decision API](guide/Manual.md#decision-api-and-reuse) · [Class reference](https://www.alekpopovic.com/threat_Intelligence/api/_index.html)

## <img src="brand/icons/dashboard.svg" width="24" alt=""> Rails workspace

Triage alerts, assign owners and review evidence in an existing Rails application. The engine denies access until you configure authorization.

```ruby
gem "threat_intelligence", "~> 4.0", require: "threat_intelligence/engine"
```

[![Dashboard with synthetic offline records](guide/dashboard.png)](guide/Manual.md#rails-engine-and-dashboard)

[Setup and demo](guide/Manual.md#rails-engine-and-dashboard) · [Dark mode](guide/dark.png) · [Mobile](guide/mobile.png) · [Alerts](guide/alerts.png) · [Analytics](guide/analytics.png)

## <img src="brand/icons/network.svg" width="24" alt=""> Where does a verdict come from?

```mermaid
flowchart LR
  A[Indicator] --> B[Normalize]
  B --> C[Local rules and feeds]
  B -. Online only .-> D[Configured providers]
  C --> E[Evidence and scoring]
  D --> E
  E --> F[Report or review]
  classDef key fill:#65f1cf,color:#0a1226,stroke:#39caba
  class A,F key
```

| Task | Guide |
| --- | --- |
| Restrict what leaves your application | [Privacy defaults](guide/Manual.md#privacy-defaults) · [Provider settings](guide/Manual.md#provider-configuration) |
| Manage local evidence | [Feed imports](guide/Manual.md#local-indicators-and-automation) · [STIX and TAXII](guide/Manual.md#stix-and-taxii) |
| Integrate a service | [API v2](guide/Manual.md#api-v2) · [Access control](guide/Manual.md#authorization-and-organizations) |
| Maintain a deployment | [Operations](guide/Manual.md#operations) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) |

## <img src="brand/icons/chart.svg" width="24" alt=""> Classifier measurements

![Historical holdout recall rose from 1.60% to 25.32% with expanded warnings. False alarms rose from 2 to 13.](brand/recall.svg)

On the same historical holdout, enabling expanded warnings in 1.6.0 flagged 2,796 additional phishing URLs and four additional legitimate URLs. Evaluate your own traffic before changing policy.

[Sample and limitations](guide/Manual.md#classifier-regression-data) · [Reproduce benchmarks](BENCHMARKS.md) · [Raw counts](benchmark/results.json)

---

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Brand assets](https://www.alekpopovic.com/threat_Intelligence/Brand.html) · [Code of conduct](CODE_OF_CONDUCT.md) · [MIT license](LICENSE.txt)
