# ThreatIntelligence

Ruby library and CLI for defensive reputation checks. Analyze IP addresses, domains, HTTP(S) URLs, MD5, SHA-1 and SHA-256 file identifiers, sender domains and autonomous system numbers. No file uploads or target page downloads are required.

**Treat local URL warnings as a review aid.** The default URL classifier identified only 8.68% of the phishing URLs it could parse in [an independent dataset](#classifier-regression-data). An unflagged URL can still be malicious.

[Rails dashboard](#rails-engine-and-dashboard) · [Upgrade to 4.0](#upgrading-to-40) · [GitHub Releases](https://github.com/alekpopovic/threat_Intelligence/releases) · [Vodič na srpskom](README.sr.md) · [Architecture](ARCHITECTURE.md) · [Benchmarks](BENCHMARKS.md) · [Contributing](CONTRIBUTING.md)

## Installation

Ruby 3.2 or newer is required. Install from [RubyGems.org](https://rubygems.org/gems/threat_intelligence) and try an offline lookup.

```sh
gem install threat_intelligence -v 4.0.0
threat_intelligence check example.org --offline
```

For a Bundler project using RubyGems.org, add this line to your Gemfile.

```ruby
gem "threat_intelligence", "~> 4.0"
```

To use [GitHub Packages](https://github.com/users/alekpopovic/packages/rubygems/package/threat_intelligence) instead, [configure Bundler authentication](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-rubygems-registry) with a classic token scoped to `read:packages`. Keep credentials outside the Gemfile. Use a scoped source for this gem.

```ruby
source "https://rubygems.org"
source "https://rubygems.pkg.github.com/alekpopovic" do
  gem "threat_intelligence", "~> 4.0"
end
```

Both registries serve identical archives. The Git checkout and original GitHub Release files retain the historical name `threat_Intelligence`. The registry archives contain the same files with updated package metadata, so use each source's own SHA-256 checksums. Choose one installation source per project.

### Installing from Git or a local build

The checkout selects Ruby 4.1.0 and Bundler 4.1.4. To use Git directly, add the following to your Gemfile.

```ruby
gem "threat_Intelligence", git: "https://github.com/alekpopovic/threat_Intelligence.git",
  require: "threat_intelligence"
```

To build and install from a checkout, run

```sh
gem build threat_Intelligence.gemspec
gem install "./threat_Intelligence-$(ruby -r ./lib/threat_intelligence/version -e 'print ThreatIntelligence::VERSION').gem"
threat_intelligence check https://example.org --offline
```

The installed gem retains the legacy `require "threat_Intelligence"`. Use lowercase `require "threat_intelligence"` for new applications.

## Upgrading to 4.0

If installing from GitHub Releases, download `threat_Intelligence-4.0.0.gem`, `SHA256SUMS` and any other desired
assets from the [4.0.0 release](https://github.com/alekpopovic/threat_Intelligence/releases/tag/v4.0.0).
In a new folder containing the downloads run

```sh
sha256sum --ignore-missing --check SHA256SUMS
gem install ./threat_Intelligence-4.0.0.gem --no-document
threat_intelligence check example.org --offline
```

1. Keep existing Ruby, CLI and Rack v1 entry points. The core remains independent
   of Rails. Results add an observation UUID and UTC timestamp. Persist these
   fields for repeat delivery. Duplicate lookups coalesced within one batch
   represent a single observation. Legacy rows with identical summaries and
   no observation identifiers cannot distinguish independent occurrences.
2. For a persistent workspace, back up the application database and use
   `require: "threat_intelligence/engine"` in the Gemfile. Run
   `bin/rails generate threat_intelligence:install --skip` and
   `bin/rails db:migrate`. Keep custom initializers and existing mounts.
   Enable [storage](#persistent-rails-workspace) and review [role mappings](#authorization-and-organizations).
   A legacy boolean true grants full administrative access. The previous
   in-memory and SQLite activity windows remain available without migrations.
3. Restart workers and web processes. Run
   `TI_ORGANIZATION=default bin/rails threat_intelligence:doctor` and check
   the mounted page with both a denied and an authorized user.
   Use [API v2](#api-v2) separately. Its credentials are independent of v1.
4. To roll back, stop new jobs and ingestion, restore the earlier code and
   configuration and keep a backup of the new tables. The down migrations
   delete the workspace tables and their data. Avoid rolling back unrelated
   host migrations.

## Rails Engine and dashboard

[Desktop preview](guide/dashboard.png) · [Dark mode](guide/dark.png) · [Mobile preview](guide/mobile.png) · [Alerts](guide/alerts.png) · [Analytics](guide/analytics.png)

![Threat Intelligence dashboard showing explicitly labeled sample data](guide/dashboard.png)

For a local offline demo after installing Rails, rackup, Puma and sqlite3,
run `TI_DEMO_RECORDS=1 threat_intelligence_dashboard` and visit
`http://127.0.0.1:18781/intel/`. It creates temporary sample records.
For a production installation use the host authorization examples below.

The dashboard is optional. It uses the host application's sessions, self-hosted CSS and vanilla JavaScript. No asset pipeline build, CDN, Node runtime or Rails dependency is required for CLI users. The Engine is tested on Rails 8.1.

### Mount in an existing Rails application

Load the Engine during boot so Rails can discover its controllers, views and routes. In the host Gemfile use the Engine entry point in place of the plain library entry point.

```ruby
gem "threat_intelligence", "~> 4.0", require: "threat_intelligence/engine"
```

Add the following to `config/initializers/threat_intelligence.rb`. This example uses an existing Warden session and the host user's `admin?` predicate. Replace it with your host's authorization logic. The default denies every request. Keep the host's session and CSRF middleware enabled.

```ruby
engine = ThreatIntelligence::Engine
engine.access = ->(request) { request.env["warden"]&.user&.admin? == true }
engine.settings.offline = true
engine.settings.expanded_warnings = true
engine.settings.blocklist = ["blocked.example.org"]
# Share the dashboard store with ordinary gem analyses in this process.
ThreatIntelligence.config.activity = engine.settings.activity
```

Inside the host's `Rails.application.routes.draw` block add the mount, restart the app and sign in as an authorized user.

```ruby
mount ThreatIntelligence::Engine => "/threat-intelligence"
```

For the existing validator and Active Job integration also require `threat_intelligence/rails`. An engine mount is independent of the Rack API. Authorization covers the whole dashboard, including the data, exports and analysis action. The controller inherits directly from ActionController::Base. It does not inherit your ApplicationController filters. Do not expose a single shared store across mutually untrusted tenants.

### Data storage and privacy

The default dashboard starts empty in offline mode and keeps the latest 2,000 observations per process. Pass the same Activity instance to other Config objects to include their results. The analysis action strips URL paths, queries and fragments from activity and disables outbound path and query sharing. Public hostnames and other permitted indicators can reach providers when you enable online mode. Local SQLite feed indexes are opened read-only on the dashboard. Build the feed index in a separate import job. Use upstream limits for authorized analysis requests and review provider quotas. The provider screen displays configuration and observed outcomes, not live availability.

To keep observations across restarts install the optional sqlite3 2.x gem and configure the store before sharing it. Create connections **after** forking in a prefork host. Run one instance per worker against the same local file, then close each store on worker shutdown.

```ruby
store = ThreatIntelligence::Activity.new(path: Rails.root.join("storage", "activity.sqlite3").to_s, limit: 5000)
ThreatIntelligence::Engine.settings.activity = store
ThreatIntelligence.config.activity = store
```

Stored records contain displayed hosts, IPs, hashes, ASNs, timestamps, rule names, scores, warnings and provider states. Protect the database, backups and downloaded JSON. The retention limit is 1–10,000 records. The browser filters this retained window by UTC date, indicator and verdict. Risk score and lexical URL score have different meanings. Flagged means suspicious or malicious. Review queue membership uses the separate manual review decision. Selecting an indicator opens its evidence summary. Export downloads only the filtered rows.

### Local demonstration and tests

From a checkout with Rails, Rackup, Puma and the gem dependencies available on the same Ruby, run `bin/dashboard`. With an installed gem, run `rackup -o 127.0.0.1 -p 18781 examples/dashboard.ru` from the repository and visit `http://127.0.0.1:18781/intel/`. The demo uses synthetic offline activity, explicitly labeled in the header. Never expose its local-only authorization example as a deployed application. The dashboard mounted in your application never seeds demo records.

Run `ruby spec/integration/engine.rb` against an installed package. To exercise the UI, install playwright-core in a development environment, point `CHROME_BIN` at Chromium, and run `node spec/integration/dashboard.cjs` while the demo is up.

## Upgrading from 2.0 to 3.0

1. Restart workers and start new resume journals. Existing 1.0 JSON reports, both Ruby require paths and CLI exit codes remain supported.
2. Update CSV error filters from `error` to `failed`. History trend deltas are omitted for older snapshots missing scoring context. Compare now reports changes inside the classification object.
3. The default reputation algorithm remains 1.3. Evaluate 2.0 on approved labeled data before opting in. Refit calibration bins when you change algorithms, sources or profiles. The signal model is optional.
4. Enable PostgreSQL, authenticated delivery, the API and Rails separately. Nothing starts a server or forwards analysis results automatically. Keep the default offline Engine configuration until your privacy policy and provider access are confirmed.

## Migrating to 2.0

**Set privacy options before opening a service.** Each service takes a validated snapshot of the settings, including nested provider options and privacy flags. Mutating the original config no longer changes an existing service. Close existing workers before switching to offline mode, rotating credentials or restricting URL sharing. Create a fresh service for the next settings. Explicit feed reloads remain supported.

```ruby
require "threat_intelligence"

settings = ThreatIntelligence::Config.new
settings.offline = true
settings.redact_paths = true
targets = ["example.org", "https://example.org/login"]
ThreatIntelligence.each_result(targets, config: settings, max_concurrency: 2) do |result|
  puts [result.verdict, result.requires_review?].inspect
end
```

The block form closes its service on completion, early exit or exceptions. Without a block the enumerator opens a service when iteration starts. Prefer a block for partial consumption. Pass `settings.snapshot` if you need to capture settings before iteration. Caller-provided cache stores, metrics observers, history and audit streams retain their identity. A service closes the provider registry it receives. Do not reuse closed clients.

Existing `analyze`, `with_service`, `Service#each_result`, report schema 1.0, scoring 1.3, CLI exit codes and default CSV columns remain available. Start fresh resume files after an upgrade. The new CLI flags and SIEM exports are optional. See [release history](CHANGELOG.md) for classifier changes.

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

Use one target per line or a CSV file with a `target` header. Output files must be new unless continuing a checkpointed run. JSON is the default. Use `--format` or the output extension to select JSON, JSONL, CSV, YAML, Markdown (`md` or `markdown`), interactive HTML, PDF, GitHub summaries or STIX. Bulk JSON, CSV, JSONL, summary and SIEM formats stream in input order. Other formats accumulate the batch in memory. CSV contains summary fields. STIX exports an [observable bundle](https://docs.oasis-open.org/cti/stix/v2.1/cs03/stix-v2.1-cs03.html) without verdicts and skips invalid rows and redacted URLs. For collection imports, see [STIX and TAXII](#stix-and-taxii).

Use `--summary` for one compact JSON decision per line. Use `history TARGET --history DATABASE --trend` to summarize retained observations. A positive delta means improved reputation. Scores must exist at both ends. Older records without context or changes in policy, provider names, scoring profile, thresholds, quorum or algorithm version suppress the delta. Compare runs using the same profile and providers.

### Local SIEM exports

```sh
threat_intelligence bulk --offline --redact-paths --file targets.txt --format elastic --output events.ndjson
threat_intelligence check example.org --offline --format splunk
```

| Format | Local payload | Consumer setup |
| --- | --- | --- |
| `elastic`, `opensearch` | Bulk action and document pairs, newline terminated | Select the destination index in your bulk request |
| `splunk` | One HEC event envelope per line | Configure a collector and sourcetype mapping |
| `sentinel` | JSON array of event records | Map the fields in your Azure Monitor data collection rule |

These commands write files or stdout only. Your ingestion client handles authentication, batching, retries and delivery. Use service results as input. Events contain the displayed target, including paths unless redacted, decision, rule identifiers, indicator labels, version and scores. They omit provider payloads and raw error messages. `exported_at` is UTC export time. Failed inputs have a null target. Protect these files like analysis reports.

Use `--extended` with CSV or JSONL (Ruby `ReportGenerator.new(extended: true)`) to include `verdict`, `requires_review`, `decision_reasons`, `classification_score` and `indicators`. Arrays in CSV are JSON strings. The default columns and raw JSONL remain unchanged.

Exit 1 indicates invalid input, options or file errors. Exit 2 indicates a failed lookup without usable evidence. By default, success, partial and unknown results exit 0. With `--fail-on high`, high or critical rows cause exit 3 unless an input or lookup error takes precedence. Use `--fail-on-review` to return 4 for any row requiring review. Exit codes 1, 2 and 3 take precedence in that order. A conflicting high-risk row can still trigger `--fail-on high`. Use `--quiet` to suppress progress and verbose diagnostics while keeping the report and any requested explanation. Diagnostics show configured sources. Doctor checks configured Redis connectivity. Cache stats counts shared v4 Redis entries. Neither command calls external intelligence providers.

### Long-running jobs and report changes

```sh
threat_intelligence bulk --file indicators.csv --output run.jsonl --offline --resume --eta
threat_intelligence compare previous.json current.json
threat_intelligence config init settings.yml --interactive
threat_intelligence completion bash
```

Use `--resume` on the first run and repeat the same command after an interruption. This requires a regular input file and JSONL output. Keep both the report and its private `.resume` journal. The journal records a fingerprint of the command, version, enabled providers, input and settings files, plus one digest per completed row. Completed rows count toward exit codes without repeating lookups. The next run checks the digests and discards a single uncommitted output tail. Changing credentials without changing enabled providers does not invalidate the journal. Start a new report when changing accounts. Protect the journal like the report. The extra reads and flushes trade speed for recovery. `--eta` counts rows with an extra file pass and writes estimates to stderr.

Compare single or bulk JSON documents to see changes in execution status, scores, policy, warnings and conflicts. The command groups occurrences in input order by displayed type and target. Redacted URLs can share the same displayed target. Each occurrence includes changed fields and a score delta when both scores exist. The before and after records include provider contributions.

HTML reports support local search, sorting and filtering with inline JavaScript. Printing includes all rows. PDF summaries require the optional `gem "prawn", "~> 2.5"`. The GitHub format emits aggregate Markdown counts without input values.

```sh
threat_intelligence bulk example.org ::1 --offline --output report.pdf
threat_intelligence bulk example.org ::1 --offline --format github >> "$GITHUB_STEP_SUMMARY"
```

### Optional history and audit logging

Install `sqlite3` 2.x and supply a stable secret of at least 32 bytes through `TI_HISTORY_KEY`. The CLI records up to 100 summaries per input in the selected database.

```sh
threat_intelligence check example.org --offline --history history.db
threat_intelligence history example.org --history history.db
```

In Ruby set `config.history = ThreatIntelligence::History.new("history.db", key: ENV.fetch("TI_HISTORY_KEY"), limit: 100)`. Use `config.history.entries(target)` for newest first. Lookups use HMAC-SHA256 over the exact trimmed input. Changing the key changes the identifier. Protect the database and manage retention across distinct inputs. Stored timestamps, scores and decisions are readable. For a separate JSONL audit trail without input values, set `config.audit_log = ThreatIntelligence::AuditLog.new(io)`. Close both the history and the audit stream after the service finishes.

Generate completion scripts with `completion bash`, `completion zsh` or `completion fish`. Source the matching output in your shell after enabling its completion system.

### Saved settings

```sh
threat_intelligence config init settings.yml
threat_intelligence config validate --config settings.yml
threat_intelligence check example.org --config settings.yml --profile strict --format md
threat_intelligence providers health
threat_intelligence cache stats --json
threat_intelligence benchmark --iterations 500
```

The new YAML file defaults to offline mode and path redaction. Pass it explicitly after the command. Command-line options are applied after YAML settings. Supported keys are `scoring_version`, `bulk_cache_size`, `expanded_warnings`, `profile`, `offline`, `share_query`, `share_path`, `redact_paths`, `provider_concurrency`, `provider_queue_size`, `analysis_timeout`, `evidence_half_life`, `redis_namespace`, `local_feeds`, `import_memory_limit`, `feed_checksums`, `blocklist`, `allowlist` and `brands`. Keep secrets in the environment. By default provider health reports configuration only (`live_checked: false`). The benchmark runs offline.

Add an optional `environments` mapping to the file and select it with `--config settings.yml --environment ci`. The selected values override the base settings. Explicit flags take precedence.

```yaml
offline: true
environments:
  ci:
    profile: strict
    redact_paths: true
```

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

`with_service` reuses client connections, rate limits and caches within the block and closes them on return or exception. Each standalone `analyze` builds a fresh service. Provider concurrency defaults to 1. Set 2–32 to share a bounded provider pool across the service, independently of bulk workers. The pool queues up to `config.provider_queue_size` tasks (default 128). Submissions wait for space within the analysis deadline. Adapter implementations must be thread-safe. Exponential retry delays use jitter and respect Retry-After. Memory caches evict least recently used entries per client. An API-mandated duration takes precedence over provider and global TTL settings.

`status` describes execution. `verdict` returns a symbol. Conflicts give `:inconclusive`, high and critical risk give `:malicious`, medium risk or a local URL warning gives `:suspicious`, and remaining rows give `:low_risk` or `:unknown`. Local policy overrides evidence. Review is requested for incomplete execution and ambiguous or suspicious verdicts, except explicit policy decisions. A negative review flag alone cannot establish safety. Use the verdict as well. Ruby helpers are methods. Single JSON reports include verdict and review in `summary`. Bulk JSON and JSONL preserve the underlying result hashes. Weighted source contributions in `reputation.explanation` sum to the reputation before rounding. A null contribution indicates that the minimum source count was unmet.

Conflict handling applies to `result.malicious?` too. It returns false for an inconclusive verdict, while `result.suspicious?` returns true. Rails validation with `reject_unknown: true` also rejects inconclusive results.

JSON reports and raw result rows include `schema_version` with value `"1.0"`. The [JSON Schema](lib/threat_intelligence/report-v1.json) ships at `ThreatIntelligence::Result::SCHEMA_PATH`. Validate each JSONL line separately. See the [validator example](spec/integration/schema.rb).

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
threat_intelligence feeds list --config settings.yml
threat_intelligence feeds validate local.csv
threat_intelligence feeds lookup example.test local.csv
threat_intelligence feeds stats local.csv
threat_intelligence feeds import local.csv --output normalized.jsonl
threat_intelligence check example.test --offline --feed normalized.jsonl --explain
threat_intelligence bulk example.test 192.0.2.3 --offline --feed local.csv --progress --format csv
threat_intelligence benchmark
```

Set `config.local_feeds = ["local.csv"]` or repeat `--feed PATH`. CSV headers, JSON arrays and JSONL objects share the same schema. Required fields are `type` and `value`. Types are `domain`, `ip`, `cidr`, `url`, `hash` and `asn`. Optional fields are an identifier `source`, an integer `reputation_score` from 0 to 100 (default 0), and ISO 8601 timestamps `observed_at` and `expires_at`. Include timezones. The observation must fall between the Unix epoch and now. The age limit and half-life apply to dated evidence. The lookup command checks local feeds offline with host policies disabled. Include no query or fragment in feed URLs. Local matching uses the normalized path before report redaction, ignoring query and fragment. URL and domain lookups are separate. Use a host policy to apply a domain rule to every URL on that host.

By default the service indexes files in memory on construction. Call `service.reload_local_feeds!` after changes or pass a nonempty array of replacement paths. A successful reload returns the number of unique indicators. A failed reload leaves the previous snapshot available. Files are deduplicated and active matches contribute the lowest reputation as one `local_feed` source. Unmatched and expired entries contribute nothing. Import without `--output` validates and counts unique indicators only. Exported JSONL also retains expiry information. Explicit block rules take precedence over allow rules, then feeds. CIDR prefixes must use network addresses with zero host bits. Local feeds can be combined with remote sources. Use `--offline` to prevent remote disclosure.

For persistent storage, add `gem "sqlite3", "~> 2.0"` to the application. Use a dedicated, writable database on local storage. File-backed indexes use SQLite WAL mode so independent readers can continue during replacement. Keep the database and its `-wal` and `-shm` files together. Use the SQLite backup API or close all connections before copying. Coordinate writers and avoid network filesystems.

```ruby
config = ThreatIntelligence::Config.new
config.offline = true
config.storage = :sqlite
config.database_path = "indicators.sqlite3"
config.local_feeds = ["local.csv"]
ThreatIntelligence.with_service(config: config) do |service|
  p service.analyze("192.0.2.3").verdict
end
```

Opening with a nonempty file list or reloading replaces the contents of `ti_entries_v1` in a transaction. Use `config.local_feeds = []` to reopen an existing index without importing again. SQLite streams CSV, JSONL and JSON arrays record by record. The in-memory backend retains the full index. Back up existing databases before opening with 1.4.0. The first open adds the observation column and rebuilds the unique index. Allow space for the migration and stop older writers first. Expired rows are pruned on open and with `store.prune_expired!`. Use `ThreatIntelligence::FeedReader.new(paths).each` for normalized, ungrouped records.

For incremental SQLite changes, call `service.update_local_feeds!(remove: ["removed.csv"], add: ["added.csv"])`. Both files use the local format. Removals delete records with the same type, normalized value and source. Additions ignore exact duplicates. To change a score, remove the old record and add its replacement in the same call. Use stable, explicit source names. On error the transaction rolls back. Read `result.providers.dig(:local_feed, :provenance)` for matching sources, scores and Unix expiry times.

For integrity checks, set `config.feed_checksums = { "local.csv" => expected_sha256 }` with a lowercase SHA-256 digest from a trusted channel. When this mapping is nonempty, every import path, including updates, needs an entry. Verification uses a temporary copy and imports those exact bytes. Allow disk space for the largest file.

To require detached signatures, set `config.feed_public_key` to a trusted Ed25519 public key in PEM format. Supply a 64-byte raw signature beside each file, for example `local.csv.sig`. Sign the ASCII string `threat-intelligence-feed-v1:` followed by the file's lowercase SHA-256 hex digest, without a newline. Configuring both signatures and checksums requires both to match.

On Linux, `config.import_memory_limit` sets a sampled process RSS budget in bytes. Imports check before reading, every 128 records and at the end. With this option, the reader also caps JSON objects, JSONL lines and CSV fields at up to 1 MiB. Memory can exceed the budget between checks. Unavailable RSS accounting causes an error.

### Recovering a large import

```ruby
store = ThreatIntelligence::SQLiteFeed.new("indicators.sqlite3", [])
begin
  store.resume_import(["local.csv"], batch_size: 1000) { |rows| warn rows.to_s }
ensure
  store.close
end
```

Rerun with the same ordered paths, contents and gem version. The reader verifies and rereads the inputs and skips staged rows. Use `restart: true` to discard a checkpoint. The live index changes only after the last batch. Allow disk space for input copies, staging, the active index and SQLite journals. Coordinate writers during a replacement. The return value counts input rows including duplicates.

For read-only workers set `config.storage = :sqlite_readonly`, `config.database_path` to an existing upgraded index and `config.local_feeds = []`. Alternatively open `ThreatIntelligence::SQLiteFeed.new(path, [], read_only: true)`. Workers skip migration and pruning, filter expired evidence at lookup, and reject writes. Maintain the index through a separate writer. WAL readers may still need access to shared memory and sidecar files.

Run `ThreatIntelligence::SQLiteFeed.healthy?(path)` for a read-only integrity check. To recover from trusted files use `ThreatIntelligence::SQLiteFeed.rebuild("fresh.db", paths, checksums: pins)` and switch to the new database after verification. The destination must be new.

`--timeout 15` sets the per-input deadline. `--provider-concurrency 4` controls provider workers. `--explain` and `--progress` write diagnostics to stderr. Use `--fail-on low|medium|high|critical` for a numeric risk-level threshold. Unknown risk does not trigger this flag. Check the JSON separately for conflicts. Streaming output may be incomplete after an input or output error. `cache clear --yes` deletes all v4 evidence keys in the selected Redis namespace. Quota keys are preserved. Set `TI_REDIS_NAMESPACE` or `config.redis_namespace` to 1–64 ASCII letters, digits, hyphens or underscores. Applications using the same Redis database and namespace (default `threat_intelligence`) share evidence and distributed quota counters. Changing the namespace starts both with new keys.

## STIX and TAXII

Use [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) observable bundles from a trusted source. The importer recognizes domain names, individual IPv4 and IPv6 addresses, HTTP(S) URLs without query or fragment, ASNs and file hashes. It selects one supported file hash in SHA-256, SHA-1, MD5 order. Other object types, including Indicator patterns, are skipped. This is a subset importer. It does not validate an entire STIX document or infer risk from membership. Only import collections with a known purpose and assign an explicit local reputation.

```ruby
bundle = JSON.parse(File.read("observables.json"))
File.open("observables.jsonl", "wx", 0o600) do |io|
  ThreatIntelligence::STIX.import(bundle, io, source: "reviewed", reputation_score: 20)
end
```

For a [TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html) collection, configure the authorized HTTPS collection objects URL ending in `/objects/`. Never accept the URL from an untrusted report. The reader uses the configured request limits and offline setting. It supports bearer tokens and cursor pagination. An invalid or repeated cursor or a page limit raises an error. Write to a new staging file and load it only after all pages succeed. A failed import can leave partial output.

```ruby
client = ThreatIntelligence::TAXII.new(endpoint: ENV.fetch("TAXII_OBJECTS_URL"),
  token: ENV.fetch("TAXII_TOKEN"))
begin
  File.open("staging.jsonl", "wx", 0o600) do |io|
    client.each_bundle(max_pages: 100) do |page|
      ThreatIntelligence::STIX.import(page, io, source: "reviewed", reputation_score: 20)
    end
  end
ensure
  client.close
end
```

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

Alternatively, subclass `ThreatIntelligence::Provider`, declare `provider_name` and `supports`, then register the instance as in [the provider example](examples/provider.rb). Use `scored` for numeric evidence and `contextual` for metadata. Return JSON-compatible data within `max_response_bytes`. Invalid encodings, nonfinite numbers, excessive nesting and duplicate keys after string conversion yield a failed provider response. Use Unix seconds from zero through the current time or omit the timestamp.

## Interpretation

Reputation increases with safer evidence. Risk score is 100 minus reputation. The default levels are critical below 20, high from 20, medium from 50 and low from 80. No usable evidence gives unknown and a null score. The service averages available scores by weight. VirusTotal gives full credit for harmless votes and half for suspicious votes, excluding inconclusive votes. AbuseIPDB contributes 100 minus abuse confidence. Positive threat-list matches contribute zero reputation. Absence from a list supplies no score. MISP and OTX counts are contextual.

Evidence with a timestamp older than the configured maximum is excluded. Undated evidence is accepted. `result.coverage` is the percentage of eligible scoring sources supplying usable scores, with a denominator at least as large as the minimum source requirement. Disabled sources (including missing keys), skipped lookups and contextual OTX/MISP counts are excluded. Failed, expired and unmatched scoring sources reduce coverage. Confidence equals coverage unless the spread reaches the conflict threshold (default 50 points), which halves confidence and flags disagreement. This is a coverage heuristic. Review the evidence before blocking. CLI summaries can report an indeterminate detection during disagreement.

An exact normalized host, IP or CIDR policy skips lookups, with block taking precedence. Local URL indicators use a separate 0–100 scale, flagging suspicious input at 25 points. Brand matching uses a limited character mapping, one-edit comparisons, adjacent swaps and common account-related affixes. Domain reputation, URL reputation and heuristic signals remain separate.

### Scoring profiles and freshness

Set `config.scoring_profile = :strict` or pass `--profile strict`. The thresholds below are the reputation at which each level starts. Lower values than the high threshold are critical.

| Profile | Minimum sources | High | Medium | Low |
| --- | ---: | ---: | ---: | ---: |
| balanced (default) | 1 | 20 | 50 | 80 |
| strict | 2 | 30 | 60 | 90 |
| conservative | 2 | 10 | 40 | 80 |

Selecting a preset resets both settings. For Ruby overrides, select `:custom` to retain current values and then set `min_sources` and `thresholds`. Below the required count the score is null.

`result.evidence_quality` is the mean freshness percentage of dated, scored evidence. Each source starts at 100 and falls linearly to zero at `max_age` (default 30 days). Read `result.dig(:reputation, :dated_sources)` for the sample count. Quality is null without timestamps and measures freshness only. To give older scores less weight, set `config.evidence_half_life = 86_400` for one day. Each half-life halves the weight, capped at 40 halvings. By default age weighting is off. Undated evidence retains its full weight and expired evidence is excluded in both modes.

### Independent sources and profile comparison

```ruby
config = ThreatIntelligence::Config.new
config.provider_options[:primary] = { source_group: "catalog" }
config.provider_options[:mirror] = { source_group: "catalog", reliability: 0.8 }
config.conflict_threshold = 40
evidence = { primary: { reputation_score: 90 }, mirror: { reputation_score: 85 } }
scores = ThreatIntelligence::ScoringEngine.new(config.validate!).compare(evidence)
p scores.transform_values { |row| row.slice(:overall_score, :independent_sources, :risk_level) }
```

Reliability multiplies weight before aging and accepts 0.000001 through 1 (default 1). Assign matching `source_group` values when services reuse the same data. Each group counts once for coverage and the minimum source requirement. Its combined weight is capped at its strongest member. Unassigned sources remain independent. Conflicting individual scores still trigger review. Set `conflict_threshold` from 1 through 50 to flag disagreement sooner.

Read `result[:reputation]` for `scoring_version`, effective thresholds, independent source count, spread and conflicting sources. The algorithm version is separate from the report schema. `result.decision_reasons` and `--explain` show the policy, risk level, provider conflict, URL warning or incomplete execution behind the verdict. Profile comparison reuses one timestamp and performs no lookups.

### Decision rules and calibration

```ruby
rules = ThreatIntelligence::Rules.new([
  { name: "thin_evidence", confidence_below: 60, sources_below: 2, action: :review },
  { name: "raised_risk", risk_at_least: 40, action: :flag }
])
p rules.simulate(result)
config.rules = rules
```

Simulation evaluates an existing result without a new lookup or mutation. Set rules before creating a service to apply them. Conditions within a rule must all match. A review requests manual triage. A flag can raise a suspicious verdict. Explicit host policies, conflicts and malicious verdicts retain priority.

For historical calibration, supply pairs of integer confidence and independently verified correctness, such as `[85, true]`, to `config.calibration = ThreatIntelligence::Calibration.new(samples, minimum: 30)`. Read `result.dig(:reputation, :calibration)` for sample count and accuracy percentage in the matching ten-point bin. The last bin includes 100. Sparse bins, missing scores and conflicts yield nil. Estimates leave the verdict unchanged. Raw confidence measures coverage adjusted for conflicts. It is not a probability. For separate populations use `config.calibration_by_type[:url] = ThreatIntelligence::Calibration.new(url_samples)` and similarly for `:domain`, `:ip`, `:hash` or `:asn`. An explicit model with insufficient samples returns nil. Only unconfigured types use the global model. Collect samples for the same scoring profile and provider mix.

## Operations

- For explicit provider misses use `negative_cache_ttl` in the provider options. Zero disables storage of new misses. By default the normal TTL applies. A provider-mandated duration still takes precedence. After a cooldown one recovery request tests the provider before other requests resume.

- Defaults include a 10-second HTTP timeout, one retry, 60 requests per rolling minute per client, a 4,096-byte input limit and a 2,000,000-byte response limit. Review provider quotas. Each batch accepts 1–64 workers. Identical inputs share work within a batch.
- The default in-process cache holds up to 1,024 entries per client for 3,600 seconds. Use `REDIS_URL` for shared caching, `cache_store = :null` to disable, or a Rails-compatible cache object. For Safe Browsing keep caching enabled. Set `distributed = true` with Redis for shared per-provider quotas. Coalescing and circuit breakers are local.
- Use `config.observer = ThreatIntelligence::Metrics.new(io: $stderr)` for structured events. Supply `tracer:` for OpenTelemetry event spans and `notifications:` for ActiveSupport. Serve `config.observer.prometheus` through an authenticated metrics endpoint in your application. Supply an OpenTelemetry histogram instrument via `histogram:` to record seconds with provider and event attributes. Read `metrics.snapshot` for cumulative totals plus nearest-rank p50/p95/p99 seconds over the last 1,024 durations per series. CLI `check` and `bulk` accept `--metrics json` or `--metrics prometheus` on stderr. Omit other diagnostics when parsing stderr. Metrics include analysis and provider latency histograms, queue size, active workers and circuit state.
- For Rails see the [initializer](examples/rails_initializer.rb). ActiveModel supports `validates_with ThreatIntelligence::ReputationValidator, attributes: [:target], reject_unknown: true`. Use `ThreatIntelligence::AnalysisJob.perform_later(target)` and subscribe to `threat_intelligence.analysis`. With Sidekiq installed, require `threat_intelligence/sidekiq` and call `ThreatIntelligence::AnalysisWorker.perform_async(target)`. The worker emits status through the configured observer. Neither adapter stores results permanently.

## Development

```sh
bundle install
bundle exec rake
bundle exec steep check -j 2
bundle exec bundle-audit check --update
bundle exec ruby examples/offline.rb
bundle exec ruby benchmark/analysis.rb
bundle exec ruby benchmark/quality.rb
bundle exec ruby benchmark/trends.rb
bundle exec rake docs
bundle exec ruby benchmark/performance.rb
bundle exec ruby benchmark/import.rb 1000000
bundle exec ruby benchmark/soak.rb 600
bundle exec ruby spec/integration/mutations.rb
bundle exec rbs -r uri -r ipaddr -I sig validate
bundle exec ruby bin/prepare_release.rb
```

CI runs tests with at least 98% line and 95% branch coverage, linting, an isolated Redis check, advisory checks, and Steep checks for the library, executable and examples. To exercise Redis locally set `TI_TEST_REDIS` to a dedicated test instance. RSpec uses WebMock and replay-only VCR. Rails and Sidekiq adapters require their respective gems.

The soak test checks worker cleanup and result consistency. On Linux it also bounds RSS growth. CI runs a short smoke test. The mutation runner applies 57 selected changes in separate processes and requires an assertion failure for each. RBS describes the public API. Steep uses local dependency declarations for libraries with incomplete type information. YARD renders the API reference under `doc/api/`.

After successful tests on main, GitHub Actions archives the gem, a CycloneDX 1.6 inventory of resolved runtime dependencies, the YARD archive and SHA-256 checksums. Local release preparation writes the gem, inventory and checksums under `pkg/`. Optional integrations installed separately are outside this inventory. Ordinary pushes only prepare artifacts. See the [release instructions](CONTRIBUTING.md#publishing-releases) for publishing a draft, a stable GitHub Release, GitHub Packages and RubyGems.org.

See [changes](CHANGELOG.md), [conduct](CODE_OF_CONDUCT.md) and the [MIT license](LICENSE.txt).

### Provider status codes

Read `result.dig(:reputation, :provider_statuses)` for per-source outcomes. A source may be `disabled` (missing key), `skipped` (local policy, offline or privacy), `failed`, `expired`, `contextual`, `unmatched` (negative list lookup), `inconclusive` (no usable votes), or `scored`. Skipped lookups do not add evidence to `result.providers`. Optional feeds that were never enabled are absent. The checked count excludes disabled and skipped sources. A failed contextual lookup makes a successful result partial without reducing scoring coverage.

Set `config.analysis_timeout = 15` to share 15 seconds across provider calls, cache and quota waits, retries, DNS and nested URL domain lookups for each input. The default `nil` keeps individual timeouts only. Completed evidence survives expiration. Interrupted and remaining lookups report `error_type: "DeadlineExceeded"`. A provider raising its own timeout reports `ProviderTimeout`. This is a Ruby timeout, so native code that delays interruption and cleanup can delay return.

### URL and job privacy

```ruby
config.privacy do |privacy|
  privacy.redact_paths = true
  privacy.share_query = false
end
config.provider_options[:virustotal] ||= {}
config.provider_options[:virustotal][:share_path] = false
```

Per-provider `share_path: false` and `share_query: false` can restrict the global settings. The existing top-level accessors still work.

- `config.redact_paths = true` or `--redact-paths` replaces paths with `/` in service results and exports. Path segment counts remain visible. Removing a path, query or fragment sets `url_redacted` to true. STIX omits those URL observables.
- `config.share_path = false` or `--no-share-path` skips full URL checks for non-root paths. VirusTotal, URLhaus, PhishTank, Safe Browsing, ThreatFox and MISP otherwise receive the URL including its path and, only with explicit consent, its query. Fragments are removed. DNS and domain-only checks can still receive the hostname.
- Use `AnalysisJob.enqueue_host(target)` or `AnalysisWorker.enqueue_host(target)` under `ThreatIntelligence` for host-only jobs. These discard sender names, URL paths, queries and fragments before serialization and perform a host lookup only. Direct `perform_later` and `perform_async` calls enqueue the original argument. Run `ruby -Ilib spec/integration/jobs.rb` with ActiveJob, ActiveModel and Sidekiq 8.1 installed to inspect fake queues.

A rejected worker promise produces a sanitized `WorkerError` row (CLI exit 2). Input and output errors still use exit 1. To measure ordered streaming with repeated targets, simulated delays and failures, run `for w in 1 5 20; do bundle exec ruby benchmark/bulk.rb "$w" 200; done`. Peak process memory is reported on Linux.

### Classifier regression data

Run `bundle exec ruby benchmark/classifier.rb` for counts and rates by group. Undefined rates are null. The 48 manually labeled synthetic examples in `benchmark/urls_v1.csv` use reserved domains and documentation addresses. Labels describe expected heuristic warnings for mixed scripts, imitation of fictional brands orbit and nova, IP literals and suspicious path terms. Ordinary educational pages and searches should stay unflagged. These fixtures measure regressions against predefined expectations. Add a new version when changing labels.

| Group | v1 false alarms / ordinary | v1 missed / suspicious |
| --- | ---: | ---: |
| International | 0 / 6 | 0 / 6 |
| Brand | 0 / 6 | 0 / 6 |
| Search and educational | 0 / 12 | — |
| Address and path | 0 / 6 | 0 / 6 |

Versions v1 through v3 now inform development. Run `bundle exec ruby benchmark/classifier.rb v4` for a separate synthetic evaluation. It contains 50,000 unique URLs generated from 25 different fictional brands, ten templates and 200 path variants per brand. The labels represent expected warnings. Repetition limits generalization to production traffic.

| Version and synthetic set | False alarms / ordinary | Missed / suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.2.0 v3 baseline | 960 / 5,000 | 400 / 5,000 | 0.8273 | 0.9200 | 0.8712 |
| 1.3.0 v2 development | 0 / 1,440 | 0 / 960 | 1.0000 | 1.0000 | 1.0000 |
| 1.3.0 v3 development | 0 / 5,000 | 0 / 5,000 | 1.0000 | 1.0000 | 1.0000 |
| 1.3.0 v4 evaluation | 1,000 / 25,000 | 0 / 25,000 | 0.9615 | 1.0000 | 0.9804 |
| 1.3.0 v5 baseline | 2,006 / 50,000 | 0 / 50,000 | 0.9614 | 1.0000 | 0.9803 |
| 1.4.0 v4 | 0 / 25,000 | 0 / 25,000 | 1.0000 | 1.0000 | 1.0000 |
| 1.4.0 v5 | 0 / 50,000 | 0 / 50,000 | 1.0000 | 1.0000 | 1.0000 |

The v5 generator combines 50 fictional brands, ten templates and 200 seeded variants per brand. CI requires zero errors on v1–v4. The v5 budget is at least 0.985 for precision, recall and F1 and at most 0.015 for each error rate. These synthetic sets exercise known rules and use matching brand lists.

**Independent evaluation.** Run `bundle exec ruby benchmark/phiusiil.rb /path/to/data.csv` with the extracted [PhiUSIIL Phishing URL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) by Arvind Prasad and Shalini Chandra, UCI Machine Learning Repository, 2024, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The benchmark uses only URL and label columns offline with default classifier settings. It reports aggregates and never visits the URLs.

Of 235,795 rows, the parser rejected 22 phishing URLs. Of the remaining 100,923 phishing URLs, version 1.4.0 flagged 1,636 and missed 99,287. It flagged six of 134,850 legitimate URLs. Precision was 99.63%, recall 1.62% and F1 3.19%. Version 1.3.0 caught two more with the same false alarm count. The synthetic improvements did not improve detection here. See `benchmark/results.json` for the counts.

Version 1.5.0 added warnings for cleartext account access, embedded domain names, hyphenated account prompts and combinations of unusual labels with account paths. These are lexical signals. The classifier does not observe forms or page content.

| PhiUSIIL sample | Detected | Missed | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.4.0 full | 1,636 | 99,287 | 6 | 99.63% | 1.62% | 3.19% |
| 1.5.0 full | 8,160 | 92,763 | 48 | 99.42% | 8.09% | 14.95% |
| 1.4.0 holdout | 284 | 17,456 | 2 | 99.30% | 1.60% | 3.15% |
| 1.5.0 holdout | 1,636 | 16,104 | 9 | 99.45% | 9.22% | 16.88% |
| 1.6.0 default holdout | 1,695 | 16,045 | 9 | 99.47% | 9.55% | 17.43% |
| 1.6.0 expanded holdout | 4,491 | 13,249 | 13 | 99.71% | 25.32% | 40.38% |

Version 1.6.0 adds account prompts on complex hosts. Enable `--expanded-warnings` or `config.expanded_warnings = true` to also flag digit-heavy or hyphenated hosts with subdomains and nested subdomains over HTTP. These occur on legitimate infrastructure too. Validate on your own traffic before enabling. The development sample contains very few representative HTTP negatives. The same historical holdout has been measured before. These numbers do not estimate accuracy on new traffic.

Run `bundle exec ruby benchmark/phiusiil.rb /path/to/data.csv split expanded` for both partitions in one pass. Omit `expanded` to reproduce the defaults.

Append `development` or `holdout` to the PhiUSIIL command to reproduce the split introduced for 1.5.0. A fixed SHA-256 partition groups registrable domains, falling back to hosts and then to the raw input for rejected rows. Roughly one in five groups goes to the holdout. Earlier aggregate results were already known. The holdout contains 17,740 valid phishing URLs and 26,860 legitimate URLs. Five additional phishing inputs were rejected. Re-evaluate on fresh labeled traffic before relying on these warnings.

For exact comparisons use the repository lockfile and the same CSV. The benchmark reports versions and the input checksum under `environment`. The reference run used Ruby 4.1.0, public_suffix 7.1.0, URI 1.1.4, Addressable 2.10.0 and CSV SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`. Public suffix updates can move hosts between cohorts. On Ruby 4.0.5 changing only public_suffix from 7.0.5 to 7.1.0 reproduced the reference holdout counts.

### Mixed SQLite workload

Run `bundle exec ruby benchmark/mixed.rb 1000000` with an optional list of authorized local feed paths after the count. The benchmark uses a temporary database and three independent readers, checks the previous and replacement snapshots, then checks database integrity. It generates domain, IP, CIDR, URL, file digest and ASN records. Reserve ASN 1 for snapshot checks. No remote provider is contacted.

### Authorized provider checks

Live contract smoke checks are excluded from RSpec and CI. Supply one authorized provider key and a provider-approved, non-sensitive test value using environment variables `TI_PROVIDER`, `TI_TYPE` and `TI_APPROVED_INDICATOR`. Run `TI_LIVE=1 bundle exec ruby spec/integration/live.rb`. Alternatively run `threat_intelligence providers health --live` with those three variables. This sends one explicitly selected fixture, bypasses cache, and rejects private hosts and URLs with queries or fragments. The output includes provider, UTC timestamp, success, evidence status and elapsed milliseconds. A failed lookup exits 2, invalid settings exit 1. Keep the result in a private verification log. No live verification is implied by passing offline CI.

### Optional local signal model

Pass labeled pairs of `[indicators, phishing_boolean]` from the unmodified classifier to `config.signal_model = ThreatIntelligence::SignalModel.new(samples, version: "training-1")`. This fits a Bernoulli naive Bayes model with Laplace smoothing. Each class needs 30 observations by default. A positive prediction adds a warning. The model is disabled by default and its output is uncalibrated. Never train on your own verdicts.

For dated, independently labeled data use `bundle exec ruby benchmark/temporal.rb sample.csv 2026-01-01`. Supply CSV columns `date,URL,label` with ISO dates, 0 for phishing and 1 for legitimate. The benchmark discards future examples sharing training domains and compares the baseline and model on the same remaining rows. It emits aggregate metrics only. Historical PhiUSIIL results are not a temporal test.

### Scoring 2.0 preview

Set `config.scoring_version = "2.0"` (YAML requires quotes). Configure e.g. `config.provider_options[:virustotal] = { reliability_by_type: { ip: 0.8, domain: 0.9 } }`. Per-type reliability replaces the provider default for score weighting. Confidence additionally scales coverage by the mean of the best reliability × time decay in each contributing group. Conflict still halves confidence. Calibrated bins include approximate Wilson 95% bounds. Fit separate calibration samples for the selected version and use independently verified outcomes. Version 1.3 remains the default.

### Managed local snapshots

Use a dedicated private POSIX directory and a single writer. Run these commands against your authorized local inputs. Schedule the update in your own job runner after each source refresh.

```sh
threat_intelligence feeds update versions source.csv --dry-run
threat_intelligence feeds update versions source.csv
threat_intelligence feeds verify versions
threat_intelligence check example.org --offline --feed versions/current.jsonl
threat_intelligence feeds prune versions
threat_intelligence feeds rollback versions SAVED_DIGEST
```

Save the version returned by each update. The current symlink switches atomically. Reload long-lived services explicitly. Status reports distinct indicators and active, expired and stale record counts. Pruning writes a new version without expired rows. Archive or delete unneeded inactive versions according to retention requirements. Input pins and signatures apply before normalization. Output digests detect corruption and do not authenticate the publisher. This manager builds snapshots in memory. Use SQLite imports for larger sources.

### PostgreSQL feed storage

Install the optional `pg` gem. Set `config.storage = :postgresql`, `config.database_url = ENV.fetch("TI_DATABASE_URL")` and leave `local_feeds` empty. Use a dedicated schema with a trusted search path, a restricted role and verified TLS for remote deployments. PostgreSQL requires network access and is rejected in offline mode. The adapter creates its versioned table and indexes on first use. Reuse a service to share the five-connection pool.

Use `service.reload_local_feeds!(paths)` explicitly to replace all rows and `service.update_local_feeds!(add: additions, remove: removals)` for deltas. For maintenance use `ThreatIntelligence::PostgresFeed.new(config.validate!)`, call `prune_expired!` and close the store. Back up the schema using pg_dump and test pg_restore into an isolated database before switching readers. PostgreSQL stores feed entries only. Local analysis history remains separate.

### Evidence correlation

Use `threat_intelligence correlate results.jsonl` on trusted local JSONL reports, or `ThreatIntelligence::Correlation.new.analyze(rows)` on service results. The output lists one-based row numbers sharing hosts, DNS addresses, ASNs, hashes and local sources. Shared infrastructure or a common feed alone does not establish malicious activity. A timeline aggregates displayed targets, available timestamps and verdicts. Redacted URLs can merge distinct observations. Memory grows with the supplied batch. No additional lookups occur.

### Optional delivery

Only explicit calls to `Delivery#deliver` send data. Use approved service results and an authorized destination. Offline mode rejects delivery.

```ruby
sink = ThreatIntelligence::Delivery.new(endpoint: ENV.fetch("TI_INGEST_URL"),
  format: :splunk, token: ENV.fetch("TI_INGEST_TOKEN"), failures: $stderr)
begin
  sink.deliver(rows, batch_size: 50, max_bytes: 500_000)
ensure
  sink.close
end
```

Use `:elastic` or `:opensearch` with an index-specific bulk endpoint, `:splunk` with HEC, or `:sentinel` and `:webhook` for JSON arrays. Use a Splunk token or a bearer token respectively. URL paths and queries are omitted. HTTPS redirects are refused. Throttling retries honor bounded delays. Bulk retries reuse document IDs within the request. Partial failures stop the stream and report the batch offset, size and error class. Reconcile ambiguous outcomes before replay. Exactly-once delivery across runs is not guaranteed. Rotate credentials by replacing the client. Validate mappings on a staging collector before deploying. For QRadar or a local relay, `EventExport.new.cef(row, syslog: true)` returns a syslog-framed CEF string without sending it.

### Batch reuse

`config.bulk_cache_size` (also YAML) defaults to zero. Set 1–10,000 to retain that many successful results across batches of one enumeration. Exact repeated inputs reuse the original timestamp, decision, audit and history entry. Copies remain independently mutable. The cache lasts until eviction or end of enumeration. Leave disabled for changing feeds, long-running streams or per-occurrence accounting. Applications with Redis can use `Cache#get_many` and `Cache#set_many` for ordered reads and pipelined writes. The soak benchmark reports allocations and GC milliseconds.

### Monitoring and audit integrity

`Metrics.new(max_series: 256)` bounds event/provider pairs and forwards only the event identity, numeric durations, delays and worker gauges. Use stable labels. New series are dropped at the limit.

For authenticated JSONL use `AuditLog.new(io, key: key)` with a secret of at least 32 bytes from your secret manager. Use a single writer per stream. Flush the file and save `log.head` in separate trusted storage. Verify from the beginning with `AuditLog.verify(io, key: key, expected_head: saved_head)` and resume appending only after verification using `head: saved_head`. Use separate streams for rotated keys. Authentication does not encrypt data. Restrict read access to the log and the checkpoint.

### Optional Rack API and CLI image

Install Rack, rackup and Puma in the host project. Supply `TI_API_TOKEN` from a secret manager (32–512 printable non-space ASCII characters) and run `rackup -o 127.0.0.1 examples/api.ru`. Requests require an Authorization header with the Bearer token. The sample runs offline. Provide an explicit Config to API.new to opt into online analysis. Paths and queries are withheld. Use TLS at the reverse proxy, suppress body logging and impose upstream connection, time and aggregate quota limits. Each process permits 60 authenticated requests per rolling minute by default. Rotate the token by replacing the Rack app and close its service on shutdown.

| Route | Input |
| --- | --- |
| POST /api/v1/analyze | JSON `{"target":"example.org"}` |
| POST /api/v1/bulk | JSON `{"targets":["::1","example.org"]}` |
| GET /api/v1/health | Process status and offline mode |
| GET /api/v1/providers | Configured sources, no live checks |
| GET /api/v1/metrics | Per-process counters and latency summaries |
| GET /api/v1/version | Library version |

The input limit is 64 KiB and 100 indicators. Inspect each result's status and verdict even with HTTP 200. For an isolated CLI run, build `docker build -t ti-cli .` then run `docker run --rm --network none ti-cli check example.org --offline --summary`.

### Persistent Rails workspace

With Rails 8.1, Active Record and either SQLite or PostgreSQL installed, require
`threat_intelligence/engine` in the host before Rails initializes. Run
`bin/rails generate threat_intelligence:install` then `bin/rails db:migrate`.
The generator adds the mount at `/intel`, a private offline initializer and reversible
migrations. Review the generated access policy. Its default denies every request.
Use `--demo` only for a local development host. This enables local access with
temporary sample activity in development. The gem runs independently of Rails.

For a single workspace configure `engine.settings.activity =
ThreatIntelligence::RecordStore.new(organization: "operations")` after requiring
`threat_intelligence/records`. The store retains redacted observations, normalized
indicator identities, provider outcomes, scoring contributions, rule detections
and audit entries. URLs with identical redacted representations share an identity.
Active Record retention is operator-managed. Memory and the lightweight SQLite
activity adapter retain their existing bounded windows. No automatic data migration
from an existing activity window occurs.

Persistent dashboards page and filter in SQL. Choose a date window, open a
result for its latest 50 observations and related hosts, or enable Live for
30-second refreshes while the tab is visible. JSON downloads from a persistent
store contain the first 1,000 matching rows. Bulk mode accepts up to 25 lines.
Set `TI_DEMO_RECORDS=1` with SQLite and Active Record installed to try this in
the temporary local demo.

### Operational review

Rerun the installer after upgrading and keep any customized initializer.
Migrate before restarting the host. Suspicious, inconclusive and malicious
observations open or update an alert per redacted indicator. Reviewers can
record notes, set priority and UTC deadlines, and open a related incident or
investigation. Repeated evidence reopens resolved alerts. Suppression and
false-positive decisions persist until explicitly changed. A stale edit
returns HTTP 409. Schedule `store.escalate!` to raise overdue open records to
critical priority once per deadline. Protect notes like any other internal
ticket data. Their contents are stored verbatim.

### Authorization and organizations

The single-workspace callback may return `true` to grant full access.
For multiple organizations require the records adapter and return a trusted
identity from your host's existing session and policy checks. For example,

```ruby
ThreatIntelligence::Engine.access = lambda do |request|
  user = request.env["warden"]&.user
  next false unless user&.can_review_intelligence?

  { actor: user.id.to_s, organization: user.organization_id.to_s, role: user.intelligence_role }
end
```

Use stable internal IDs. Viewer accounts can read activity and cases. Analysts
can analyze indicators, add notes and change ordinary statuses. Managers can
also assign owners, change priority and deadlines, suppress alerts and create
related cases. Administrators have full access. Account management remains
in the host. Never derive roles or organizations from client headers or form data.
Identity-based access uses separate Active Record scopes and isolated cache
namespaces. It defaults to offline analysis. To enable custom policies provide
`Engine.tenant_settings = ->(org) { configurations.fetch(org) }`. Use dedicated
feed stores, credentials, history, metrics and audit destinations for each
organization. The host controls those integrations.

### API v2

Require `threat_intelligence/api_v2` with Active Record, Active Job, Rack
and the installer migrations. Mount `ThreatIntelligence::APIv2.new` at
`/api/v2` or map it in a Rack host. Keep API v1 mounted separately if needed.

```ruby
tokens = ThreatIntelligence::Records::Token
secret = tokens.issue(organization: "operations", actor: "reporter",
  permissions: ["read"], expires_at: Time.now + 86_400)
# Transfer the secret once via a confidential channel. Revoke with tokens.revoke(secret).
```

Send `Authorization: Bearer <secret>` over TLS. Tokens are random, stored as
digests and limited to 60 requests per calendar minute by default, across
processes. Pass `redis:` for Redis counters. Read tokens can download the
OpenAPI 3.1 description at `GET /api/v2/openapi.json`. Import it in Swagger UI.
List pages are zero-based. An `x-request-id` identifies each response.
The server records permission checks without the token or input.

| Permission | Routes relative to the mount |
| --- | --- |
| read | GET indicators, indicators/:id, indicators/:id/history, alerts, reports, statistics, quality, providers, feeds, jobs/:id, openapi.json |
| analyze | POST analyze or jobs with a target, bulk with up to 100 targets |
| manage | PATCH alerts/:id with current lock_version and case fields, PATCH indicators/:id/lifecycle with state |
| monitor | GET health, readiness, version, metrics |

Jobs accept a single bare hostname or IP. Active Job receives an organization
and job ID. The database holds the host until completion. Configure a durable
queue in production. Set `ThreatIntelligence::APIv2.tenant_settings` in both
server and workers to opt into organization-specific configuration. The
default is offline. Apply TLS, body and request limits at the ingress.

### Local model releases and feedback

Use a trusted, private directory and a single writer for model versions.
`ModelRegistry.new(directory, public_key: pem)` accepts an Ed25519 public
key. Call `registry.publish(model, signing_key: key, dataset: sha256,
cutoff: "2026-01-01")` on an authorized signing host. The returned digest
identifies the signed parameters, training counts, dataset SHA-256 and cutoff.
Use `registry.metadata(digest)`, `config.signal_model = registry.current` or
`registry.activate(previous_digest)` to inspect, load or roll back a version.
Recreate services after activation. Keep signing keys outside the registry.
Use only named signals in training. Model outputs remain uncalibrated.

The temporal benchmark includes Brier score and label prevalence shift on
unseen domains. The case editor records human outcomes separately. API v2
`GET /quality` groups reviewed observations by outcome and original verdict.
These labels are self-selected and never automatically retrain the model.

### Feed automation and maintenance

Require `threat_intelligence/automation` on web and worker hosts. Register
only approved HTTPS sources, from trusted server configuration.

```ruby
ThreatIntelligence::FeedSync.sources = {
  ["operations", "approved"] => {
    url: "https://feeds.example.org/list.csv", directory: "/srv/private/ti",
    public_key: File.read("/etc/ti/feed.pub"), keep: 5, max_bytes: 20_000_000
  }
}
ThreatIntelligence::FeedSyncJob.perform_later("operations", "approved")
```

The publisher must provide the detached Ed25519 signature described above as
a Base64 `X-Feed-Signature` header. Redirects are rejected. The source must
be configured even when using the job runner. Configure Active Job with
your durable queue adapter and schedule from the host. No timer starts at
load. A private shared POSIX directory stores signed-input imports,
conditional HTTP state is in SQL, and the most recent rejected payload
is quarantined locally. Use `FeedSync.new(org, name).path` as a trusted
local feed in a fresh service. Roll back using `rollback(digest)`.
Indicator lifecycle is review metadata and never overrides scoring.

With `TI_ORGANIZATION` set, run `bin/rails threat_intelligence:doctor`,
`threat_intelligence:stats`, `threat_intelligence:escalate` or set
`TI_FEED` and run `threat_intelligence:feeds:sync`. Preview cleanup with
`TI_RETENTION_DAYS` and `threat_intelligence:cleanup`. Explicitly set
`TI_APPLY=yes` after backup to delete eligible analyses and cascading
evidence and reviews. Cases retain their latest linked analysis. Notes,
audit records and indicators have separate operator-managed retention.

### Large installations

PostgreSQL replacements use a temporary table with COPY and publish distinct
rows in one transaction. Grant TEMP on the database to the importer and
allow space for staging, indexes and write-ahead logging. Pool size defaults
to five and `config.postgres_pool_size` accepts 1–64. Set database statement,
connection and lock timeouts for the dedicated database role. Choose import
timeouts to accommodate the full replacement. Size all pools across processes.
Increase `config.cache_generation` and recreate services to invalidate provider
cache entries without resetting distributed provider quotas. Old keys retain
their expiry. Rails caches daily aggregate counts for up to 30 seconds when a
cache store is available. Keys include organization, date window and newest ID.

### Optional integrations

Use `--format ecs` for redacted JSON Lines with [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event)
or `--format ocsf` for [OCSF 1.3 detection findings](https://github.com/ocsf/ocsf-schema/blob/v1.3.0/events/findings/detection_finding.json).
The latter emits only suspicious and malicious observations. Local decision
fields live in `threat_intelligence` or `unmapped`. Both formats strip URL
paths, queries and fragments. Validate the mapping against your collector
and index templates before routing production events.

```ruby
router = ThreatIntelligence::Integrations.new(
  slack: ->(payload) { approved_slack_client.post(payload) },
  webhook: ->(payload) { internal_queue.push(payload) }
)
router.notify(:webhook, store.cases("alert").first)
router.archive(rows, client: private_s3_client, bucket: "approved-archive", format: "ecs")
```

The host provides each authenticated transport. Slack, Teams, email, Jira
(pass `project:`), ServiceNow and webhook payloads omit indicators, notes and
owner details. Only explicit calls send data. Use an S3-compatible client
configured for AWS or MinIO with private access, encryption and lifecycle
policies. The archive defaults to a 50 MB temporary file limit.
Import `examples/grafana.json` with a default Prometheus datasource scraping
the host's protected `Metrics#prometheus` output.

For local API v1 testing, export a private `TI_API_TOKEN` and run
`docker compose up --build`. The container runs offline as a non-root
user and publishes port 9292 only on IPv4 loopback. Stop with
`docker compose down`. Keep the token out of files and shell history.
