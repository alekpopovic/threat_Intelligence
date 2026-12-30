# ThreatIntelligence roadmap after 4.0.0

See [Rails setup](guide/Manual.md#rails-engine-and-dashboard) and the [upgrade guide](guide/Manual.md#upgrading-to-40).

## Next improvements

Start with recovery under load and independent URL evaluation. A missed job can hide an alert, and a URL with no warnings can still be malicious. The version numbers below are proposed milestones. Dates remain open.

### 4.1.0 — Reliability and recovery

- [ ] Run the [offline soak](benchmark/soak.rb) for two hours and then eight hours. Publish throughput, peak memory, garbage collection time and final thread count alongside the [five-minute baseline](#load-checks). Require zero result drift and no leaked workers.
- [ ] Interrupt Active Job and Sidekiq workers during a batch, restart them and replay queued work. Reconcile observation IDs to verify that every accepted row has a recorded outcome and retries create no duplicate alerts.
- [ ] Repeat the [workspace benchmark](benchmark/workspace.rb) with representative organization sizes during a feed replacement. Compare 95th-percentile query latency and write throughput before deciding whether to partition PostgreSQL tables.

### 4.2.0 — URL warnings and evidence quality

- [ ] Collect a fresh, independently labeled sample spanning HTTP, internationalized domains and shared hosting. Reserve later observations from unseen registrable domains for [temporal evaluation](benchmark/temporal.rb).
- [ ] Compare default and expanded warnings on the same sample. Publish counts of missed threats, false alarms and rejected inputs by traffic group. Keep current defaults until the trade-offs are reviewed against the [historical results](guide/Manual.md#classifier-regression-data).
- [ ] Show why a verdict needs review in the CLI and Rails dashboard. Cover missing evidence, expired sources and conflicting signals with examples that produce the same explanation in both interfaces.

### 4.3.0 — Rails review workflow

- [ ] Let analysts save alert filters by owner, severity and due date. Test that saved views respect organization boundaries and changes to the user's role.
- [ ] Add bulk assignment with a preview, per-alert permission checks and an audit entry for every change. Report stale records without overwriting another analyst's edits.
- [ ] Make the review flow usable by keyboard on desktop and mobile. Test focus after live refresh and provide text equivalents for chart values and color-coded statuses.

### 4.4.0 — Provider and SIEM compatibility

- [ ] Run the [opt-in provider checks](guide/Manual.md#authorized-provider-checks) with approved indicators and dedicated credentials, starting with VirusTotal and AbuseIPDB. Keep normal CI offline and record only redacted outcomes.
- [ ] Send approved synthetic fixtures to staging receivers for each supported ingestion mapping. Verify parsed timestamps, severity, observation IDs and redaction. Test partial acknowledgements and retries, then publish a compatibility table by receiver version.

### Release and documentation maintenance

- [ ] Configure RubyGems Trusted Publishing for this repository and verify a new release through the [publication workflow](CONTRIBUTING.md#publishing-releases). Compare registry checksums and test installation in a clean Ruby project.
- [ ] Check generated Wiki pages for drift against the [manual](guide/Manual.md) on every documentation change. Report differences for review before overwriting any edits made on GitHub.

## Delivered through 4.0.0

- [x] Ship an optional Active Record workspace, host roles and organization-scoped activity.
- [x] Provide review workflows, authenticated API v2, host checks and signed feed updates.
- [x] Ship signed model registry, SQL performance tests, ECS and OCSF export mappings.
- [x] Add an isolated Rails dashboard, authenticated Rack API and opt-in redacted activity storage.
- [x] Support temporal model evaluation, scoring 2.0, authenticated audit records and local snapshot rollback.
- [x] Test PostgreSQL with concurrent readers, Redis batching and local correlation of existing results.
- [x] Provide explicit SIEM delivery and local CEF output. HTTP acknowledgements are tested using mocked collectors.

## Load checks

A local run on Ruby 4.1.0 processed 50,000,000 distinct synthetic ASNs in **six independent SQLite files** in 128.517 seconds, including generation and verification. Total database size was 3,584,360,448 bytes. All six quick checks and sample lookups passed. A later single-file run completed in 728.845 seconds for the replacement step. See [benchmark conditions](BENCHMARKS.md).

A five-minute local smoke test processed 1,985,408 synthetic offline observations on Ruby 4.1.0. Sampled resident memory was 51,288 KiB at baseline and peaked at 56,904 KiB. One thread remained at shutdown. Extend the run using `bundle exec ruby benchmark/soak.rb 7200`. Use `bundle exec ruby benchmark/shards.rb 50000000 6` on a Unix host to generate, import, reopen and verify six disjoint SQLite databases. This has a different workload from the single-index benchmark.

## Earlier work on 2.0.0

See [migration guidance](guide/Manual.md#migrating-to-20) for service configuration and streaming.

- [x] Preserve review decisions in extended reports, provide local SIEM exports and separate report writers from CLI status handling.
- [x] Add opt-in expanded warnings, type-specific calibration, explicit provider probes, latency monitoring and read-only SQLite workers.

## Earlier evaluation

See the [upgrade guide](CHANGELOG.md#upgrade-from-140) for SQLite and URL warning changes.

- [x] Split the [PhiUSIIL evaluation](guide/Manual.md#classifier-regression-data) by registrable domain and improve holdout recall from 1.60% to 9.22%. False alarms increased from two to nine.
- [x] Exercise concurrent readers during a large mixed import and add a smaller repeatable CI check.

## Local measurements for 1.5.0

The original SQLite journal mode produced busy errors during replacement of 360,000 records. With WAL enabled, three independent readers observed complete snapshots while loading one million synthetic records and 235,773 host records derived offline from the [licensed PhiUSIIL sample](guide/Manual.md#classifier-regression-data). The resulting database contained 1,220,070 unique indicators including the snapshot marker. The local run took 40.693 seconds and completed 1,242 snapshot reads. The maximum measured lookup duration was 0.5 ms. Timing excludes input generation and the final integrity check. Scheduling delays before a read starts are outside this measurement.

## Local measurements for 1.4.0

After index changes, the ten million row SQLite import took 145.36 seconds on Ruby 4.1.0, averaging 68,795 rows per second with peak RSS of 44,576 KiB. The database occupied 684,433,408 bytes. The original run below took 157.426 seconds. Hardware and other workloads affect timing.

A five-minute offline stability check on the development build processed 1,915,200 rows with one thread at shutdown. Sampled memory rose from 51,292 KiB to a peak of 57,308 KiB.

## Local measurements for 1.3.0

- An offline run on Ruby 4.1.0 imported one million synthetic ASNs from CSV into SQLite in 14.096 seconds. Peak process memory was 44,172 KiB. The benchmark checked count, persisted samples and a missing value after reopening the database.
- A 120-second soak processed 848,896 offline rows. Sampled resident memory ranged from a baseline of 47,268 KiB to a peak of 55,588 KiB. The run ended with one thread.
- Run `bundle exec ruby benchmark/import.rb` and `bundle exec ruby benchmark/soak.rb 120` to repeat these workloads. Compare runs on the same hardware.

## Verification history

### 1. Separate provider availability from scoring coverage

[ScoringEngine](lib/threat_intelligence/scoring_engine.rb) uses only eligible scoring sources in the confidence denominator. OTX and MISP contribute context.

- [x] Track disabled, skipped, failed, expired, contextual and scored responses separately. Replace comparisons against error message text with stable status codes.
- [x] Calculate coverage against eligible scoring providers and document how missing keys, minimum source counts and conflicting evidence affect the result.

**Acceptance test** — Compare a valid VirusTotal result alone and with an OTX pulse count. Both runs should produce the same reputation and confidence. A timeout from an enabled scoring provider should appear in the report and reduce coverage.

### 2. Verify provider contracts

The automated suite uses synthetic responses. Start with VirusTotal and AbuseIPDB, then cover each optional [feed](lib/threat_intelligence/clients/feed.rb).

- [x] Add fixtures for matches, no matches, missing fields, unexpected field types, authentication errors and rate limits.
- [x] Add the opt-in live test runner in `spec/integration/live.rb`. Keep ordinary CI offline.

**Acceptance test** — A malformed response produces a provider error. An empty blocklist result contributes no score. Neither case can independently yield a low-risk verdict. Live tests leave no secrets in fixtures, logs or CI artifacts.

### 3. Test privacy across every output

- [x] Use synthetic secrets in query strings, fragments, sender addresses and URL paths. Check [service results](lib/threat_intelligence/service.rb), reports, CLI diagnostics, telemetry and background job payloads.
- [x] Add an option to suppress URL paths in reports. Document which URL components each enabled provider receives.

**Acceptance test** — Offline analysis makes zero DNS, HTTP and Redis calls. With query sharing disabled, a URL containing a query triggers no full-URL lookup. A separate public hostname lookup remains permitted in online mode.

## Reliability under load

### 4. Isolate bulk failures and duplicate results

[Service#each_result](lib/threat_intelligence/service.rb) isolates duplicate results and keeps input order within bounded batches.

- [x] Give each row independent nested data and preserve input order when a worker fails.
- [x] Benchmark a slow provider, repeated targets and mixed failures. Record throughput, peak memory and time to first JSONL result.

**Acceptance test** — Mutating one duplicate leaves the other unchanged. A failed row produces an error record and subsequent rows still appear. Run the same workload at 1, 5 and 20 workers.

Local Ruby 4.1.0 sample from [the bulk benchmark](benchmark/bulk.rb), 200 rows with 40 simulated failures. Repeated inputs share one lookup per batch, so throughput also reflects deduplication.

| Workers | Rows/s | Peak KiB | First JSONL ms |
| ---: | ---: | ---: | ---: |
| 1 | 179 | 41516 | 5.63 |
| 5 | 846 | 41816 | 5.90 |
| 20 | 2975 | 41436 | 5.94 |

### 5. Set a time budget for each lookup

- [x] Apply one configurable deadline across DNS, quota waits, retries and provider calls. Preserve completed evidence when time expires.
- [x] Test Redis outages, long retry delays and recovery after the circuit breaker opens.

**Acceptance test** — With a simulated clock, a slow provider cannot extend a lookup past its deadline. The result identifies the timed-out source and retains successful evidence.

## Release checks

- [x] Evaluate the [URL classifier](lib/threat_intelligence/url_classifier.rb) on a versioned, labeled dataset. Report false positives and missed threats separately for international domains, brand lookalikes and ordinary search URLs.
- [x] Compare proposed scoring changes with 1.0.0 on the same inputs. Document changed verdicts and threshold choices in the [changelog](CHANGELOG.md).
- [x] Test the installed gem with supported Ruby versions, validate exported STIX bundles independently, and exercise Rails and Sidekiq adapters in CI.
- [x] Run the [development checks](guide/Manual.md#development), review dependency advisories and include migration examples for any changed JSON fields or CLI exit codes.

### Ten million indicator workload

Run `bundle exec ruby benchmark/import.rb 10000000` with space for the generated CSV, SQLite file and temporary indexes. A first local run on Ruby 4.1.0 took 157.426 seconds for the import with peak RSS of 44,252 KiB. The benchmark now also samples 100 deterministic keys and checks the reopened database.
