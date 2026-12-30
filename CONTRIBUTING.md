# Contributing

Use the Ruby version in .ruby-version and install dependencies with Bundler. Keep ordinary tests offline. Use reserved example indicators, synthetic provider responses and dummy credentials. Do not commit private data, logs or proprietary indicators.

1. Reproduce the behavior in RSpec. Cover failure, privacy and cleanup cases.
2. Run `CI=true bundle exec rake`, `bundle exec rbs -r uri -r ipaddr -I sig validate` and `bundle exec steep check -j 3`.
3. For classifier changes run `bundle exec ruby benchmark/quality.rb`. Record class counts, sample provenance and false alarms separately. Preserve independent evaluation data.
4. Check `bundle exec ruby benchmark/performance.rb`, `bundle exec ruby benchmark/mixed.rb 60000` and `bundle exec ruby benchmark/soak.rb 120` for changes to the service or storage layer.
5. Build with `bundle exec ruby bin/prepare_release.rb`. Install the local package into a clean environment. Test both require paths. Run the integration scripts described in the README.
6. Keep changes to JSON fields, CLI statuses, settings and runtime requirements in CHANGELOG.md. Include upgrade examples.

For the database integration tests, supply isolated disposable instances through TI_TEST_REDIS and TI_TEST_POSTGRES. The PostgreSQL test creates and drops a randomly named schema. Run browser tests only against the bundled local demo. Live provider checks require separate authorization and credentials.
