## [Unreleased]

## [4.0.0] - 2026-12-30

- Unify web privacy defaults and ship the operations dashboard with role-aware analytics, feed and job status, audit history and a documented migration path from 3.x. Core Ruby and the original Rack API remain supported.

## [3.9.0] - 2026-12-30

- Stream ECS and OCSF mappings, archive redacted events via an S3-compatible client and prepare allowlisted notifications. Add a loopback Compose API and Grafana example.

## [3.8.0] - 2026-12-30

- Stage full PostgreSQL replacements through COPY, tune pool size and rotate cache generations independently of quota namespaces. Add workspace and PostgreSQL scale tests.

## [3.7.0] - 2026-12-30

- Schedule signed, conditional HTTPS feed synchronization with quarantine and rollback. Add lifecycle management, bounded version retention and Rails maintenance tasks.

## [3.6.0] - 2026-12-30

- Sign and verify model snapshots, track training provenance, roll back by digest, surface reviewed outcomes and measure temporal Brier score and prevalence shift.

## [3.5.0] - 2026-12-30

- Mount a scoped Rack API v2 with revocable expiring tokens, shared quotas, OpenAPI, host-only Active Job checks and authenticated operational endpoints.

## [3.4.0] - 2026-12-30

- Resolve organization, actor and role from the host policy. Authorize every action server-side and separate per-organization provider cache namespaces.

## [3.3.0] - 2026-12-30

- Deduplicate alerts by indicator, manage incidents and investigations with notes, assignments, optimistic locking, audit events and deadline escalation.

## [3.2.0] - 2026-12-30

- Query persistent activity with indexed date filters, paging, timeline and relationship views. Add live refresh, bulk checks and full-range chart aggregation.

## [3.1.0] - 2026-12-30

- Add an opt-in Active Record workspace, reversible SQLite and PostgreSQL migrations and the threat_intelligence:install generator with local development samples.

## [3.0.1] - 2026-12-30

- Preserve typed scoring during profile comparisons, isolate history by weighting settings, open web SQLite feeds read-only and keep observation IDs stable across delivery retries.

## [3.0.0] - 2026-12-30

- Add an isolated, explicitly mounted Rails Engine, bounded activity storage and an interactive dashboard. Plain Ruby usage remains independent of Rails. See the Rails setup and upgrade guide.

## [2.9.0] - 2026-12-30

- Ship an opt-in Rack API with token authentication, bounded JSON input, quotas and offline defaults. Add a non-root CLI container recipe.

## [2.8.0] - 2026-12-30

- Bound telemetry series and attributes. Add optional chained authentication for audit streams, with explicit verification and external head checkpoints.

## [2.7.0] - 2026-12-30

- Optionally reuse successful results across bounded batches. Add Redis multi-read and pipelined writes. Track GC work and allocations in soak measurements.

## [2.6.0] - 2026-12-30

- Add explicit authenticated HTTPS batch delivery for SIEM ingestion and webhooks, bounded payloads, local CEF and syslog formatting.

## [2.5.0] - 2026-12-30

- Correlate existing rows by host, observed IP, ASN, hash and local provenance. Summarize repeated observations without additional network calls.

## [2.4.0] - 2026-12-30

- Add an optional pooled PostgreSQL feed store with explicit transactional replacement, deltas, retention and IPv4/IPv6 network matches.

## [2.3.0] - 2026-12-30

- Manage immutable normalized feed versions, verify and roll back snapshots, preview imports and prune expired records.

## [2.2.0] - 2026-12-30

- Opt into scoring 2.0 with type-specific source reliability, group-adjusted confidence and Wilson intervals. Existing installations keep 1.3 by default.

## [2.1.0] - 2026-12-30

- Version URL warnings, optionally train a local Bernoulli model on labeled signals and measure performance on later unseen domains.

## [2.0.1] - 2026-12-30

- Compare warning changes and suppress history deltas across incompatible scoring settings and policies. Failed CSV rows now use failed instead of error. Recommendations reflect rule and URL evidence.

## [2.0.0] - 2026-12-30

- Services now snapshot settings at construction. Create a new service after changing configuration. Existing report defaults, exit codes and both require paths remain supported. Start new resume journals after upgrading.

## [1.9.0] - 2026-12-30

- Stream local SIEM payloads for Elasticsearch, OpenSearch, Splunk HEC and Sentinel. Add concise decision summaries and history trends. No automatic delivery.

## [1.8.0] - 2026-12-30

- Open existing SQLite indexes in read-only mode. Add bounded latency percentiles, optional histogram recording and CLI metrics on stderr.

## [1.7.0] - 2026-12-30

- Support per-indicator calibration models and an explicit single-provider health check with sanitized output.

## [1.6.0] - 2026-12-30

- Detect account prompts on complex hosts and add opt-in broader URL review. Recheck warning policies before upgrading. See README for evaluation limits.

## [1.5.1] - 2026-12-30

- Add opt-in decision fields to CSV and JSONL. Explain review requests in recommendations even when no reputation score is available.

## [1.5.0] - 2026-12-30

### Upgrade from 1.4.0

- File-backed SQLite feed indexes now use WAL to keep existing reader connections responsive during large writes. Stop writers and back up before upgrading. Use local storage with space for SQLite sidecar files. Review [storage and backup guidance](guide/Manual.md#local-indicators-and-automation).
- Review the new URL warning signals and any automation using suspicious verdicts. The default classifier flagged 6,524 additional phishing URLs and 42 additional legitimate URLs on PhiUSIIL. It still missed 92,763 valid phishing URLs. Report schema and reputation scoring version are unchanged.
- Invalid provider identifiers and non-real limits fail validation. CLI commands report storage errors without exposing database paths and reject malformed feed settings before reading.
- The benchmark suite now measures independent domain cohorts and checks concurrent reads across mixed SQLite replacements. Remote provider checks remain opt-in.

## [1.4.0] - 2026-12-30

### Upgrade from 1.3.0

- Back up SQLite databases and stop older writers before the first open. The migration adds the observation timestamp, replaces indexes and prunes expired entries. Start fresh bulk and staged import checkpoints when changing versions.
- Local feeds now support optional `observed_at`, streamed JSON arrays, Ed25519 signatures, Linux memory checks, resumable SQLite imports and integrity checks. See [local storage](guide/Manual.md#local-indicators-and-automation).
- Add optional history with SQLite and a caller-managed key, an audit stream, empirical calibration and review or flag rules with simulation. The default reputation scoring version remains 1.3. The report schema version and CLI exit codes are unchanged.
- Use `feeds lookup`, `history`, `--history` and `--environment`. Compare occurrence-level score and provider changes. Search and sort HTML reports, export aggregate GitHub summaries or install Prawn for PDF.
- URL warnings recognize additional educational paths, international labels and normalized characters. The synthetic v5 benchmark has 2,006 fewer false alarms. On [PhiUSIIL](guide/Manual.md#classifier-regression-data), the default classifier caught two fewer phishing URLs and recall was only 1.62%. Do not use a missing warning to approve a URL.

### Verification and packaging

- Raise line and branch coverage requirements to 98% and 95%, exercise 57 mutations and type-check the full library with Steep.
- Add YARD documentation, checksums for the API archive and an optional manual GitHub draft job. No automatic publication.

## [1.3.0] - 2026-12-30

### Upgrade from 1.2.0

- URL warnings now consider all IDN labels, exact protected brand matches, compact account-related affixes and additional learning paths. Re-evaluate local overrides against your own traffic. The [synthetic v4 benchmark](guide/Manual.md#classifier-regression-data) has a 4% false alarm rate.
- Scoring version 1.3 adds optional provider reliability, manually designated source groups and an adjustable conflict threshold. Default weights, risk thresholds and the JSON schema version are unchanged. Compare profiles with `ScoringEngine#compare`. Inspect decision reasons before automating actions.
- SQLite streams CSV and JSONL replacements, supports transactional deltas and creates a unique index on first open. Allow space for index creation. Local evidence now includes per-source provenance. Optional SHA-256 pins apply to every imported file.
- Set per-provider negative cache lifetimes for explicit misses. A provider resuming after a cooldown admits one probe. Provider contract checks use local fixtures.
- Import supported STIX observables with an explicit score and source. Read authorized TAXII collections with bounded pagination. See [exchange limits](guide/Manual.md#stix-and-taxii).
- Start bulk JSONL with `--resume` to make later continuation possible. Add `--eta` for file jobs. Use `compare` for JSON report changes, `completion` for shell setup and `config init --interactive` for guided settings. HTML reports now offer a risk chart and filters.

### Verification and packaging

- Expand public API signatures, run selected mutations and enforce offline classifier, performance and memory budgets.
- Archive the gem, a CycloneDX runtime dependency inventory and checksums after CI. Publishing remains separate.

## [1.2.0] - 2026-12-30

### Upgrade from 1.1.0

- Keep the default balanced scoring thresholds or select a [profile](guide/Manual.md#scoring-profiles-and-freshness). Age weighting is opt-in. Read coverage, dated source counts and evidence freshness separately from confidence.
- Check `result.verdict` before taking action. Conflicting evidence now yields false from `malicious?` and is rejected by Rails with `reject_unknown: true`. Policy decisions take precedence in recommendations. CLI exit 4 is opt-in via `--fail-on-review`. Numeric `--fail-on` retains precedence.
- Accept the new `schema_version` field on JSON envelopes and result rows. Use the bundled report schema to validate exports. URLs with removed components carry `url_redacted` and are omitted from STIX. Review path and query sharing for each provider.
- Check custom providers for invalid dates, duplicate JSON keys and oversized or malformed values. Explicitly disabled registry clients are skipped. See [the provider example](examples/provider.rb) for the optional base class.
- Recheck local URL rules against application traffic. Host matching now normalizes trailing dots and mapped IP addresses. Path, redirect and brand signals have changed. See the [synthetic results](guide/Manual.md#classifier-regression-data) for error rates.

### Operations

- Index IPv4 and IPv6 prefixes, reload local feeds atomically and optionally persist them with SQLite. Set a dedicated Redis namespace when sharing a database between unrelated applications.
- Bound the provider queue, stagger retries and expose latency histograms and worker and circuit gauges.
- Add Markdown and printable HTML reports, YAML settings, CLI feed checks, provider configuration diagnostics and configurable offline benchmarks.
- Check core classes and examples with Steep and enforce 95% line and 90% branch coverage in CI.

## [1.1.0] - 2026-12-29

### Upgrade from 1.0.0

- Prefer `result.verdict` and `result.requires_review?` alongside `result[:status]`. For example, a successful lookup with conflicting scores now yields `:inconclusive`. JSON single reports expose `summary.verdict` and `summary.requires_review`. Bulk JSON streams results before metadata. Read keys by name.
- Migrate failure handling from text matching to `result.providers.dig(:virustotal, :error_type)`. Handle `ProviderTimeout`, `DeadlineExceeded`, `NetworkError`, `HTTPError`, `ProviderUnavailable`, `InvalidResponseError`, `AuthenticationError`, `RateLimitError`, `CacheError` and `ConfigurationError`. Compare indicator identities where available. Explicitly disabled providers stay disabled with valid keys.
- Opt into `--fail-on high` to return exit 3 for high or critical risk. Codes 1 and 2 retain precedence. Use `--explain` for weighted contributions, `--progress` for bulk counts and `--timeout` for a per-input deadline.
- Add service sessions, provider parallelism, LRU caching and streaming CSV and JSON. Custom adapters should register through `Registry#register`. The reserved provider name `local_feed` represents file-based evidence.
- Normalize policies and support IPv4 and IPv6 CIDRs. Add trusted local CSV, JSON and JSONL feeds with expiry. Reload by constructing a new service.
- Improve adjacent-swap and brand-affix warnings and reduce keyword weight on selected educational paths. The URL warning threshold remains 25. STIX observables now use deterministic UUIDv5 IDs and repeated objects are collapsed.


- Reproduce the 1.0.0 comparison with `sh benchmark/compare.sh` in a full Git checkout. All 16 synthetic cases retained their scores and risk levels at thresholds 20, 50 and 80. Only context and disabled-key scenarios changed from partial at 50% to success at 100%. The new verdict API marks conflicts inconclusive even when execution succeeds.

- Read provider outcomes from `result.dig(:reputation, :provider_statuses)`. Disabled and contextual sources no longer dilute confidence. One valid VirusTotal score of 90 plus OTX now yields success at 100% coverage instead of partial at 50%. Risk thresholds are unchanged.
- Bulk summaries count failed rows under errors. Worker failures emit a sanitized row and CLI exit 2. Duplicates have independent nested data.
- Set `analysis_timeout` for a shared deadline, `redact_paths` to hide paths in output and `share_path = false` to skip non-root URL lookups. Use `enqueue_host` for host-only jobs.
- Separate the nine optional feed adapters and validate response shapes before caching. The v4 cache starts cold. Old v3 keys expire under their existing TTL.
- Add synthetic classifier regression data and bulk benchmarks.

## [1.0.0] - 2026-12-25

- Add opt-in provider adapters, indicator formats and weighted reputation with conflict reporting.
- Make offline mode, private suffix controls and URL parameter redaction available through the service.
- Add pooled HTTP requests, bounded retries, shared quotas, streaming batches and multiple report formats.
- Provide optional Rails and Sidekiq adapters, operational metrics, typed API examples and a coverage gate.
- Treat missing evidence as unknown. Review the new status fields and CLI exit codes when upgrading.
- Restore gem loading and package the threat_intelligence command.
- Use Ruby 4.1.0 for development and retain Ruby 3.2 runtime support.
- Use unknown for missing evidence and explain local URL signals.
- Skip lookups for local IP literals and make Redis opt-in.
- Preserve partial provider results and return JSON for bulk reports.

## [0.1.0] - 2025-10-06

- Initial release
