# ThreatIntelligence roadmap after 1.0.0

Start with how the gem interprets provider responses. A user should be able to tell whether a lookup found a threat, returned no match, failed, or never ran. That distinction affects scoring, reports and automated decisions.

The items below are proposed work in priority order. Check each box once its acceptance criteria pass.

## First priority — Make results trustworthy

### 1. Separate provider availability from scoring coverage

[ScoringEngine](lib/threat_intelligence/scoring_engine.rb) currently counts every provider entry in the confidence denominator. OTX and MISP contribute context without a numeric score. Adding either can lower confidence even when every scoring provider succeeds.

- [ ] Track disabled, skipped, failed, expired, contextual and scored responses separately. Replace comparisons against error message text with stable status codes.
- [ ] Calculate coverage against eligible scoring providers and document how missing keys, minimum source counts and conflicting evidence affect the result.

**Acceptance test** — Compare a valid VirusTotal result alone and with an OTX pulse count. Both runs should produce the same reputation and confidence. A timeout from an enabled scoring provider should appear in the report and reduce coverage.

### 2. Verify provider contracts

The automated suite uses synthetic responses. Start with VirusTotal and AbuseIPDB, then cover each optional [feed](lib/threat_intelligence/clients/feed.rb).

- [ ] Add fixtures for matches, no matches, missing fields, unexpected field types, authentication errors and rate limits.
- [ ] Add an opt-in live test suite using authorized credentials and provider-approved test indicators. Record the last verification date and outcome for each adapter. Keep ordinary CI offline.

**Acceptance test** — A malformed response produces a provider error. An empty blocklist result contributes no score. Neither case can independently yield a low-risk verdict. Live tests leave no secrets in fixtures, logs or CI artifacts.

### 3. Test privacy across every output

- [ ] Use synthetic secrets in query strings, fragments, sender addresses and URL paths. Check [service results](lib/threat_intelligence/service.rb), reports, CLI diagnostics, telemetry and background job payloads.
- [ ] Add an option to suppress URL paths in reports. Document which URL components each enabled provider receives.

**Acceptance test** — Offline analysis makes zero DNS, HTTP and Redis calls. With query sharing disabled, a URL containing a query triggers no full-URL lookup. A separate public hostname lookup remains permitted in online mode.

## Next — Improve reliability under load

### 4. Isolate bulk failures and duplicate results

[Service#each_result](lib/threat_intelligence/service.rb) waits for a batch and shallow-copies duplicate results. Nested hashes can remain shared.

- [ ] Give each row independent nested data and preserve input order when a worker fails.
- [ ] Benchmark a slow provider, repeated targets and mixed failures. Record throughput, peak memory and time to first JSONL result.

**Acceptance test** — Mutating one duplicate leaves the other unchanged. A failed row produces an error record and subsequent rows still appear. Run the same workload at 1, 5 and 20 workers.

### 5. Set a time budget for each lookup

- [ ] Apply one configurable deadline across DNS, quota waits, retries and provider calls. Preserve completed evidence when time expires.
- [ ] Test Redis outages, long retry delays and recovery after the circuit breaker opens.

**Acceptance test** — With a simulated clock, a slow provider cannot extend a lookup past its deadline. The result identifies the timed-out source and retains successful evidence.

## Before changing defaults or publishing another release

- [ ] Evaluate the [URL classifier](lib/threat_intelligence/url_classifier.rb) on a versioned, labeled dataset. Report false positives and missed threats separately for international domains, brand lookalikes and ordinary search URLs.
- [ ] Compare proposed scoring changes with 1.0.0 on the same inputs. Document changed verdicts and threshold choices in the [changelog](CHANGELOG.md).
- [ ] Test the installed gem with supported Ruby versions, validate exported STIX bundles independently, and exercise Rails and Sidekiq adapters in CI.
- [ ] Run the [development checks](README.md#development), review dependency advisories and include migration examples for any changed JSON fields or CLI exit codes.
