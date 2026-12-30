# Contributing

Use the Ruby version in .ruby-version and install dependencies with Bundler. Keep ordinary tests offline. Use reserved example indicators, synthetic provider responses and dummy credentials. Do not commit private data, logs or proprietary indicators.

1. Reproduce the behavior in RSpec. Cover failure, privacy and cleanup cases.
2. Run `CI=true bundle exec rake`, `bundle exec rbs -r uri -r ipaddr -I sig validate` and `bundle exec steep check -j 3`.
3. For classifier changes run `bundle exec ruby benchmark/quality.rb`. Record class counts, sample provenance and false alarms separately. Preserve independent evaluation data.
4. Check `bundle exec ruby benchmark/performance.rb`, `bundle exec ruby benchmark/mixed.rb 60000` and `bundle exec ruby benchmark/soak.rb 120` for changes to the service or storage layer.
5. Build with `bundle exec ruby bin/prepare_release.rb`. Install the local package into a clean environment. Test both require paths. Run the integration scripts described in the README.
6. Keep changes to JSON fields, CLI statuses, settings and runtime requirements in CHANGELOG.md. Include upgrade examples.

For the database integration tests, supply isolated disposable instances through TI_TEST_REDIS and TI_TEST_POSTGRES. The PostgreSQL test creates and drops a randomly named schema. Run browser tests only against the bundled local demo. Live provider checks require separate authorization and credentials.

## Publishing releases

1. Update the version and changelog on `main`. Run **Ruby** in GitHub Actions on `main`. Select `draft_release` to review an unpublished draft, or `publish_release` to publish directly. The release job checks the tested commit and refuses to reuse a tag.
2. A direct release calls **GitHub Packages** after publication. A stable release published manually from a draft also triggers it. To retry or synchronize older releases, run **GitHub Packages** on `main` with one tag such as `v4.0.0` or `all`. The workflow verifies GitHub asset digests and `SHA256SUMS`, preserves the original data archive, changes the package metadata and checks the downloaded copy.
3. For RubyGems.org, configure [Trusted Publishing](https://guides.rubygems.org/trusted-publishing/) for gem `threat_intelligence`, owner `alekpopovic`, repository `threat_Intelligence` and workflow `gem-push.yml`. Alternatively, set a repository Actions secret named `RUBYGEMS_AUTH_TOKEN` with permission to push this gem.
4. Select `publish_rubygems` together with `publish_release` for a new release. For an existing release, run **RubyGems.org** on `main` with its tag. It verifies the GitHub Packages archive before publishing and compares the public RubyGems download with the same file. Both workflows skip identical versions and stop on a mismatch.
