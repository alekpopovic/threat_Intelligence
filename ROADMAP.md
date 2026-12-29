# ThreatIntelligence roadmap after 1.2.0

See the [upgrade guide](CHANGELOG.md#upgrade-from-110) for changes to scoring, export formats and operations. Track follow-up work below.

- [ ] Verify provider contracts with approved test indicators and dedicated credentials. Record each adapter separately using the [live runner](README.md#authorized-provider-checks).
- [ ] Evaluate URL warnings against independently labeled, permissioned samples. Preserve v3 as a baseline. In particular, review the 360 false alarms among 1,000 educational URLs before changing thresholds.
- [ ] Measure peak import memory for larger local datasets. SQLite lookups are indexed, but the importer still builds a complete snapshot in memory.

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
- [x] Run the [development checks](README.md#development), review dependency advisories and include migration examples for any changed JSON fields or CLI exit codes.
