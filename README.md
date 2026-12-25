# ThreatIntelligence

A Ruby library and command-line tool for checking IP addresses, domains and HTTP(S) URLs. It combines VirusTotal and AbuseIPDB lookups with DNS records and local URL heuristics. Each provider's result is available for review.

## Installation

The gem supports Ruby 3.2 or newer. Development uses Ruby 4.1.0 and Bundler 4.1.4. To install from Git, add this to your Gemfile and run `bundle install`.

```ruby
gem "threat_Intelligence", git: "https://github.com/alekpopovic/threat_Intelligence.git",
  require: "threat_intelligence"
```

To install from a local checkout, run the following commands.

```sh
gem build threat_Intelligence.gemspec
gem install ./threat_Intelligence-*.gem
threat_intelligence --help
```

The package retains its original mixed-case name. Both `require "threat_intelligence"` and the legacy `require "threat_Intelligence"` work in the installed gem.

## Configuration and privacy

| Environment variable | Purpose |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | Enable lookups of IP addresses, domains and URLs |
| `ABUSEIPDB_API_KEY` | Enable IP report lookups for the past 90 days |
| `REDIS_URL` | Enable Redis caching for successful provider responses |

All three are optional. Configure credentials through your environment or secret manager. The `config` command reports whether credentials are set.

Domain checks make DNS queries even without API keys. URL checks can send the full URL, including query parameters, to VirusTotal. Reports also contain the input URL. Avoid confidential targets and URLs containing tokens. Literal private, loopback, link-local and unspecified IPs skip provider lookups. Hostnames can still refer to internal infrastructure.

To inspect a URL locally without network access, use the classifier directly.

```ruby
require "threat_intelligence"

result = ThreatIntelligence::URLClassifier.new.classify("https://example.org/blog/antivirus")
puts result[:classification] # no_strong_indicators
```

## Command line

```sh
threat_intelligence config
threat_intelligence check ::1
threat_intelligence check https://example.org/path
threat_intelligence bulk example.org 8.8.8.8
```

Both analysis commands print JSON. Invalid targets produce exit status 1. A bulk report preserves input order and includes errors in its summary. A missing key, timeout or failed lookup appears in the provider's result and can leave the overall rating unknown. Check provider errors even when the process returns 0.

## Ruby API

```ruby
require "threat_intelligence"

ThreatIntelligence.configure do |config|
  config.timeout = 10
  config.cache_ttl = 3600
  config.rate_limit_per_minute = 60
end

service = ThreatIntelligence::Service.new
result = service.analyze("example.org")
p result[:reputation]
results = service.bulk_analyze(["::1", "example.org"], max_concurrency: 5)
puts ThreatIntelligence::ReportGenerator.new.generate(results)
```

Configure before constructing the service. Timeouts and cache TTL are in seconds. Set the request limit to suit your provider plans. Each service instance tracks a separate rolling minute per provider. Reuse a service across requests. Multiple processes do not share quotas.

## Reading the results

A higher reputation score means lower estimated risk. VirusTotal contributes the percentage of conclusive votes that are harmless, with half credit for suspicious votes. Inconclusive votes are excluded. AbuseIPDB contributes 100 minus its abuse confidence score. IP checks average available provider scores. Domain and URL checks use the VirusTotal score for that specific target.

| Score | Risk level |
| --- | --- |
| 80 through 100 | low |
| 50 to below 80 | medium |
| 20 to below 50 | high |
| Below 20 | critical |
| No usable score | unknown |

The local URL classifier uses a separate scale. A higher score means more warning signs. At 25 points it reports `suspicious`. Individual indicators, domain reputation and provider errors remain visible independently. Review these details before making a blocking decision.

## Development

```sh
ruby -v
bundle install
bundle exec rake
bundle exec exe/threat_intelligence check ::1
```

The default task runs RSpec and RuboCop. Tests use simulated provider responses and require no live API keys or Redis server. CI also builds and installs the gem on Ruby 3.2.

See the [changelog](CHANGELOG.md), [code of conduct](CODE_OF_CONDUCT.md) and [MIT license](LICENSE.txt).
