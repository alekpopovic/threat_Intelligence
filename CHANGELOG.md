## [Unreleased]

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
