# ThreatIntelligence

Ruby library and CLI for defensive reputation checks. Analyze IP addresses, domains, HTTP(S) URLs, MD5, SHA-1 and SHA-256 file identifiers, sender domains and autonomous system numbers. No file uploads or target page downloads are required.

## Installation

Runtime support starts at Ruby 3.2. The checkout selects Ruby 4.1.0 and Bundler 4.1.4. Install from Git in your Gemfile or build locally.

```ruby
gem "threat_Intelligence", git: "https://github.com/alekpopovic/threat_Intelligence.git",
  require: "threat_intelligence"
```

```sh
gem build threat_Intelligence.gemspec
gem install ./threat_Intelligence-1.1.0.gem
threat_intelligence check https://example.org --offline
```

The installed gem retains the legacy `require "threat_Intelligence"`. Use lowercase `require "threat_intelligence"` for new applications.

## Privacy defaults

- Use `--offline` or `config.offline = true` to skip DNS, external providers and Redis. Public domains otherwise generate DNS queries even without credentials.
- The service skips lookups for local IP literals, selected special-purpose ranges and configured internal suffixes. A hostname pointing at private infrastructure can still be shared. Add internal suffixes before running checks.
- Reports omit URL queries and fragments. URLs with userinfo are rejected. By default, when a URL has a query, only its public host can be checked externally. Setting `share_query = true` allows providers to receive the query. Paths remain visible. Keep credentials out of inputs, command arguments, files and job queues.
- Sender lookups use only the domain. A file digest can still identify confidential material. See [security guidance](SECURITY.md).

## CLI

```sh
threat_intelligence version
threat_intelligence providers
threat_intelligence config
threat_intelligence doctor
threat_intelligence cache stats
threat_intelligence check AS123 --offline --verbose
threat_intelligence bulk ::1 example.org --offline --format yaml
printf '%s\n' ::1 example.org | threat_intelligence bulk --file - --offline --format jsonl
threat_intelligence bulk --file indicators.csv --concurrency 4 --output new-report.jsonl
```

Use one target per line or a CSV file with a `target` header. Output files must be new. JSON is the default. Use `--format` or the output extension to select JSON, JSONL, CSV, YAML, HTML or STIX. Bulk JSON, CSV and JSONL stream in input order. Other formats accumulate the batch in memory. CSV contains summary fields. STIX exports an [observable bundle](https://docs.oasis-open.org/cti/stix/v2.1/cs03/stix-v2.1-cs03.html) without verdicts and skips invalid rows. The collector has no STIX import or TAXII client.

Exit 1 indicates invalid input, options or file errors. Exit 2 indicates a failed lookup without usable evidence. By default, success, partial and unknown results exit 0. With `--fail-on high`, high or critical rows cause exit 3 unless an input or lookup error takes precedence. Check the status and risk fields before acting. Diagnostics show configured sources. Doctor checks configured Redis connectivity. Cache stats counts shared v4 Redis entries. Neither command calls external intelligence providers.

## Ruby API

```ruby
require "threat_intelligence"

config = ThreatIntelligence::Config.new
config.offline = true
config.brands = ["example"]
config.internal_suffixes << "intranet.example.org"
config.blocklist = ["blocked.example.org"]
config.allowlist = ["trusted.example.org"]
config.signal_weights = { "Mixed scripts" => 40 }
config.thresholds = [20, 50, 80]
config.min_sources = 1
config.max_age = 30 * 86_400
config.provider_options[:virustotal] = { weight: 2, timeout: 8, limit: 4 }

result = ThreatIntelligence.analyze("https://examp1e.org", config: config)
p [result.risk_level, result.risk_score, result.confidence]
p [result.malicious?, result.suspicious?, result.indicators, result.providers]
puts result.to_json

service = ThreatIntelligence::Service.new(config: config)
begin
  rows = service.bulk_analyze(["::1", "AS123"], max_concurrency: 2)
  puts ThreatIntelligence::ReportGenerator.new.generate(rows, format: :csv)
  service.each_result(["example.org", "::1"]) { |row| p row[:status] }
ensure
  service.close
end
```

For global defaults use `ThreatIntelligence.configure { |config| ... }`. Configure before construction. Reuse the service for connection pooling, local rate limiting and caching. Avoid changing settings during concurrent calls. Use `ThreatIntelligence::URLClassifier.new.classify(url)` for local URL heuristics.

## Decision API and reuse

```ruby
config = ThreatIntelligence::Config.new
config.offline = true
config.provider_concurrency = 4
config.cache_capacity = 2048
config.provider_options[:virustotal] = { enabled: false, cache_ttl: 900 }
config.blocklist = ["192.0.2.0/24", "2001:db8::/32"]
ThreatIntelligence.with_service(config: config) do |service|
  service.each_result(["192.0.2.5", "example.org"]) do |row|
    p [row[:status], row.verdict, row.requires_review?, row.explanation]
  end
end
```

`with_service` reuses client connections, rate limits and caches within the block and closes them on return or exception. Each standalone `analyze` builds a fresh service. Provider concurrency defaults to 1. Set 2–32 to share a bounded provider pool across the service, independently of bulk workers. Adapter implementations must be thread-safe. Memory caches evict least recently used entries per client. An API-mandated duration takes precedence over provider and global TTL settings.

`status` describes execution. `verdict` returns a symbol. Conflicts give `:inconclusive`, high and critical risk give `:malicious`, medium risk or a local URL warning gives `:suspicious`, and remaining rows give `:low_risk` or `:unknown`. Local policy overrides evidence. Review is requested for incomplete execution and ambiguous or suspicious verdicts, except explicit policy decisions. A negative review flag alone cannot establish safety. Use the verdict as well. Ruby helpers are methods. Single JSON reports include verdict and review in `summary`. Bulk JSON and JSONL preserve the underlying result hashes. Weighted source contributions in `reputation.explanation` sum to the reputation before rounding. A null contribution indicates that the minimum source count was unmet.

## Local indicators and automation

Create a trusted local file such as `local.csv` with the following contents.

```csv
type,value,source,reputation_score
domain,example.test,ops,10
cidr,192.0.2.0/24,ops,0
```

```sh
threat_intelligence config validate
threat_intelligence providers --status
threat_intelligence feeds import local.csv --output normalized.jsonl
threat_intelligence check example.test --offline --feed normalized.jsonl --explain
threat_intelligence bulk example.test 192.0.2.3 --offline --feed local.csv --progress --format csv
threat_intelligence benchmark
```

Set `config.local_feeds = ["local.csv"]` or repeat `--feed PATH`. CSV headers, JSON arrays and JSONL objects share the same schema. Required fields are `type` and `value`. Types are `domain`, `ip`, `cidr`, `url`, `hash` and `asn`. Optional fields are an identifier `source`, an integer `reputation_score` from 0 to 100 (default 0), and `expires_at` as an ISO 8601 timestamp. Use a timezone. Include no query or fragment in feed URLs. Local matching uses the normalized path before report redaction, ignoring query and fragment. URL and domain lookups are separate. Use a host policy to apply a domain rule to every URL on that host.

The service loads files into memory on construction. Rebuild it after changes. Files are deduplicated and active matches contribute the lowest reputation as one `local_feed` source. Unmatched and expired entries contribute nothing. Import without `--output` validates and counts unique indicators only. Exported JSONL also retains expiry information. Explicit block rules take precedence over allow rules, then feeds. CIDR prefixes must use network addresses with zero host bits. Local feeds can be combined with remote sources. Use `--offline` to prevent remote disclosure.

`--timeout 15` sets the per-input deadline. `--provider-concurrency 4` controls provider workers. `--explain` and `--progress` write diagnostics to stderr. Use `--fail-on low|medium|high|critical` for a numeric risk-level threshold. Unknown risk does not trigger this flag. Check the JSON separately for conflicts. Streaming output may be incomplete after an input or output error. `cache clear --yes` deletes all v4 evidence keys across applications in the selected Redis database. Quota keys are preserved. Use only with a dedicated database.

## Provider configuration

Set API keys through a secret manager. Supplying a key via the documented environment variable enables the corresponding provider. Explicit `enabled: false` overrides a key. The legacy Shodan and URLScan configuration fields have no adapter. Each integration requires the user's own access and permitted use. Review the provider's current terms, commercial licensing and quotas before enabling it. The automated suite uses synthetic fixtures.

| Environment variable | Evidence |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://docs.virustotal.com/reference/overview) analysis votes, file and ASN context |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://docs.abuseipdb.com/) IP reports over 90 days |
| `URLHAUS_API_KEY` | [URLhaus](https://urlhaus-api.abuse.ch/) online URL matches |
| `PHISHTANK_API_KEY` | [PhishTank](https://phishtank.org/api_info.php) verified, valid URL matches |
| `SAFE_BROWSING_API_KEY` | [Google Safe Browsing v5](https://developers.google.com/safe-browsing/reference/rest/v5/urls/search) URL matches with response-specific cache duration |
| `THREATFOX_API_KEY` | [ThreatFox](https://threatfox.abuse.ch/api/) exact domain and URL matches |
| `MALWAREBAZAAR_API_KEY` | [MalwareBazaar](https://bazaar.abuse.ch/api/) digest matches |
| `GREYNOISE_API_KEY` | [GreyNoise Community](https://docs.greynoise.io/reference/getcommunityip) IP classification |
| `OTX_API_KEY` | [OTX](https://otx.alienvault.com/api) pulse counts |
| `MISP_API_KEY` and `MISP_ENDPOINT` | [MISP](https://www.misp-project.org/openapi/) HTTPS instance base URL for attribute counts |
| `SPAMHAUS_API_KEY` | [Spamhaus DQS](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html) ZEN and DBL queries. The DNS resolver sees the DQS key. |

Additional feeds can also be enabled with `config.provider_options[:urlhaus] = { enabled: true, key: secret }`. Use lowercase environment prefixes as symbols. For a custom extension, pass a registry to the service. It replaces optional feeds, keeping VirusTotal and AbuseIPDB. Register a client with `registry.register(:custom, types: [:ip], client: client)`. Implement `lookup(type, value)` returning a hash containing `:reputation_score` from 0 to 100, optional Unix `:last_analysis_date`, or `:error`. Extension results are included in output. Never return credentials.

## Interpretation

Reputation increases with safer evidence. Risk score is 100 minus reputation. The default levels are critical below 20, high from 20, medium from 50 and low from 80. No usable evidence gives unknown and a null score. The service averages available scores by weight. VirusTotal gives full credit for harmless votes and half for suspicious votes, excluding inconclusive votes. AbuseIPDB contributes 100 minus abuse confidence. Positive threat-list matches contribute zero reputation. Absence from a list supplies no score. MISP and OTX counts are contextual.

Evidence with a timestamp older than the configured maximum is excluded. Undated evidence is accepted. Confidence is the percentage of eligible scoring sources supplying usable scores, with a denominator at least as large as the minimum source requirement. Disabled sources (including missing keys), skipped lookups and contextual OTX/MISP counts are excluded. Failed, expired and unmatched scoring sources reduce coverage. A spread of 50 or more points halves confidence and flags disagreement. This is a coverage heuristic. Review the evidence before blocking. CLI summaries can report an indeterminate detection during disagreement.

An exact normalized host, IP or CIDR policy skips lookups, with block taking precedence. Local URL indicators use a separate 0–100 scale, flagging suspicious input at 25 points. Brand matching uses a limited character mapping, one-edit comparisons, adjacent swaps and common account-related affixes. Domain reputation, URL reputation and heuristic signals remain separate.

## Operations

- Defaults include a 10-second HTTP timeout, one retry, 60 requests per rolling minute per client, a 4,096-byte input limit and a 2,000,000-byte response limit. Review provider quotas. Each batch accepts 1–64 workers. Identical inputs share work within a batch.
- The default in-process cache holds up to 1,024 entries per client for 3,600 seconds. Use `REDIS_URL` for shared caching, `cache_store = :null` to disable, or a Rails-compatible cache object. For Safe Browsing keep caching enabled. Set `distributed = true` with Redis for shared per-provider quotas. Coalescing and circuit breakers are local.
- Use `config.observer = ThreatIntelligence::Metrics.new(io: $stderr)` for structured events. Supply `tracer:` for OpenTelemetry event spans and `notifications:` for ActiveSupport. Serve `config.observer.prometheus` through an authenticated metrics endpoint in your application.
- For Rails see the [initializer](examples/rails_initializer.rb). ActiveModel supports `validates_with ThreatIntelligence::ReputationValidator, attributes: [:target], reject_unknown: true`. Use `ThreatIntelligence::AnalysisJob.perform_later(target)` and subscribe to `threat_intelligence.analysis`. With Sidekiq installed, require `threat_intelligence/sidekiq` and call `ThreatIntelligence::AnalysisWorker.perform_async(target)`. The worker emits status through the configured observer. Neither adapter stores results permanently.

## Development

```sh
bundle install
bundle exec rake
bundle exec steep check -j 2
bundle exec bundle-audit check --update
bundle exec ruby examples/offline.rb
bundle exec ruby benchmark/analysis.rb
```

CI runs tests with at least 90% line coverage, linting, an isolated Redis check, advisory checks, and Steep checks for the public API example and registry. To exercise Redis locally set `TI_TEST_REDIS` to a dedicated test instance. RSpec uses WebMock and replay-only VCR. Rails and Sidekiq adapters require their respective gems.

See [changes](CHANGELOG.md), [conduct](CODE_OF_CONDUCT.md) and the [MIT license](LICENSE.txt).

### Provider status codes

Read `result.dig(:reputation, :provider_statuses)` for per-source outcomes. A source may be `disabled` (missing key), `skipped` (local policy, offline or privacy), `failed`, `expired`, `contextual`, `unmatched` (negative list lookup), `inconclusive` (no usable votes), or `scored`. Skipped lookups do not add evidence to `result.providers`. Optional feeds that were never enabled are absent. The checked count excludes disabled and skipped sources. A failed contextual lookup makes a successful result partial without reducing scoring coverage.

Set `config.analysis_timeout = 15` to share 15 seconds across provider calls, cache and quota waits, retries, DNS and nested URL domain lookups for each input. The default `nil` keeps individual timeouts only. Completed evidence survives expiration. Interrupted and remaining lookups report `error_type: "DeadlineExceeded"`. A provider raising its own timeout reports `ProviderTimeout`. This is a Ruby timeout, so native code that delays interruption and cleanup can delay return.

### URL and job privacy

- `config.redact_paths = true` or `--redact-paths` replaces paths with `/` in service results and exports. Path segment counts remain visible. Redacted STIX URLs represent the root only.
- `config.share_path = false` or `--no-share-path` skips full URL checks for non-root paths. VirusTotal, URLhaus, PhishTank, Safe Browsing, ThreatFox and MISP otherwise receive the URL including its path and, only with explicit consent, its query. Fragments are removed. DNS and domain-only checks can still receive the hostname.
- Use `AnalysisJob.enqueue_host(target)` or `AnalysisWorker.enqueue_host(target)` under `ThreatIntelligence` for host-only jobs. These discard sender names, URL paths, queries and fragments before serialization and perform a host lookup only. Direct `perform_later` and `perform_async` calls enqueue the original argument. Run `ruby -Ilib spec/integration/jobs.rb` with ActiveJob, ActiveModel and Sidekiq 8.1 installed to inspect fake queues.

A rejected worker promise produces a sanitized `WorkerError` row (CLI exit 2). Input and output errors still use exit 1. To measure ordered streaming with repeated targets, simulated delays and failures, run `for w in 1 5 20; do bundle exec ruby benchmark/bulk.rb "$w" 200; done`. Peak process memory is reported on Linux.

### Classifier regression data

Run `bundle exec ruby benchmark/classifier.rb` for counts and rates by group. Undefined rates are null. The 48 manually labeled synthetic examples in `benchmark/urls_v1.csv` use reserved domains and documentation addresses. Labels describe expected heuristic warnings for mixed scripts, imitation of fictional brands orbit and nova, IP literals and suspicious path terms. Ordinary educational pages and searches should stay unflagged. These fixtures measure regressions, not accuracy on production traffic or verified malicious sites. Add a new version when changing labels.

| Group | v1 false alarms / ordinary | v1 missed / suspicious |
| --- | ---: | ---: |
| International | 0 / 6 | 0 / 6 |
| Brand | 0 / 6 | 0 / 6 |
| Search and educational | 0 / 12 | — |
| Address and path | 0 / 6 | 0 / 6 |

The 48 original fixtures informed the rules. Run `bundle exec ruby benchmark/classifier.rb v2` for 2,400 separate synthetic cases generated from 96 fictional brands and five scenario templates per cohort. Precision, recall and F1 are each 0.80. There are 192 false alarms among 1,440 ordinary URLs and 192 misses among 960 suspicious URLs. All errors are concentrated in educational paths and brand suffixes. Template repetition limits generalization.

### Authorized provider checks

Live contract smoke checks are excluded from RSpec and CI. Supply one authorized provider key and a provider-approved, non-sensitive test value using environment variables `TI_PROVIDER`, `TI_TYPE` and `TI_APPROVED_INDICATOR`. Run `TI_LIVE=1 bundle exec ruby spec/integration/live.rb`. The output records provider, UTC timestamp and success only. Keep the result in a private verification log. No live verification is implied by passing offline CI.
