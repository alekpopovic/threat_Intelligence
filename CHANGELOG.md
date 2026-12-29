## [Unreleased]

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
