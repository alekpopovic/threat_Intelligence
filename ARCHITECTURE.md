# Threat Intelligence architecture

```mermaid
flowchart LR
  Ruby --> Service
  CLI --> Service
  Rack --> Service
  Rails --> Service
  Service --> Dispatch
  Dispatch --> Local[Local policies and feed index]
  Dispatch --> URL[Local URL signals]
  Dispatch --> Online[Optional provider registry]
  Local --> Evidence
  Online --> Evidence
  Evidence --> Scoring
  Scoring --> Decision
  URL --> Decision
  Decision --> Result
  Result --> Reports
  Result --> Activity
  Result --> Audit
  Activity --> Dashboard
  Reports --> Exports[Local files]
  Result --> Delivery[Explicit HTTPS delivery]
```

## Ownership

The service snapshots configuration before creating clients, worker pools and indexes. Configure privacy and credentials first. Use the block API for deterministic cleanup. A supplied provider registry is owned by that service. Activity, audit, history, metrics and application caches are owned by the caller. Each process should open its own connections after forking.

## Evidence and scoring

Local host policy takes precedence. Independent provider groups determine quorum. Coverage measures response availability. Raw confidence can be reduced by conflicts and, in scoring 2.0, by source reliability and age. Calibration records observed historical correctness. The classification score is separate from reputation. Consumers should inspect the verdict, review flag and decision reasons together.

## Entry points

| Consumer | Entry point | Boundary |
| --- | --- | --- |
| Library | threat_intelligence | Plain Ruby |
| CLI | exe/threat_intelligence | Ordered batches, output and exit status |
| API | ThreatIntelligence::API | Rack bearer authentication and per-process limits |
| Rails | threat_intelligence/engine | Isolated routes, host authorization and session CSRF |
| Jobs | threat_intelligence/rails or threat_intelligence/sidekiq | Host-only enqueue helpers |
| Durable storage | SQLiteFeed, PostgresFeed, History, Activity | Separate index and retention lifetimes |

## Privacy and retention

The dashboard stores a restricted event summary with displayed targets. History uses keyed identifiers and never stores the original input. Audit records omit the input. Each store has different access and backup requirements. The Rails engine and API default to offline. The plain Ruby service and CLI can perform DNS queries unless offline mode is enabled. Explicitly authorized SIEM delivery is separate from all analysis paths.

## Optional production components

The gem has separate load paths for the engine, Active Record storage, API v2
and automation. The engine delegates identity to the host and creates
per-request settings. A RecordStore binds organization and actor when created.
Web settings disable path sharing and SQLite feed imports. Review cases retain
the latest observation ID, and optimistic locking prevents stale form updates.
API credentials and browser sessions have separate authentication paths.
A host can run the CLI, API v1 or lightweight dashboard without loading the
persistent workspace. Endpoints and external transports are host-managed.
