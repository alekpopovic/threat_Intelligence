# Codex instructions for ThreatIntelligence

## Documentation for every gem release

For every new gem version, including patch releases, update the full
documentation and verify publication on GitHub Pages and the GitHub Wiki.
Apply this checklist to each version separately, even when releasing several
versions in one task.

1. **Prepare the documentation with the version change.** Read the version
   from `lib/threat_intelligence/version.rb` and review changes since the
   previous release. Update `CHANGELOG.md`, `README.md`, `README.sr.md`,
   `guide/Manual.md` and `ROADMAP.md`. Review API and CLI references, Rails
   setup, migration and rollback steps, configuration, examples, screenshots,
   architecture, benchmarks and security guidance. Update affected content
   and current installation commands while preserving historical versions
   and measurements.
2. **Build and check both outputs.** Follow [website/README.md](website/README.md).
   Regenerate YARD first, then run `website/build.py` to produce `tmp/site`
   and `tmp/wiki`. Fix broken links, missing sections and stale version
   references in the sources. Test the documented quick start. Include the
   source updates in the release commit before packaging the gem.
3. **Publish the Wiki after each release.** Fetch the latest
   `git@github.com:alekpopovic/threat_Intelligence.wiki.git` checkout.
   Compare all generated Wiki pages, including Home, sidebar and footer,
   with `master`. Preserve manual edits, reconcile outdated pages and
   push the reviewed changes to the Wiki repository.
4. **Verify GitHub Pages.** Confirm the Documentation workflow
   (`.github/workflows/pages.yml`) deployed the release changes from
   `main`. If no deployment ran, dispatch that workflow on `main`.
   Wait for success and check the [live site](https://www.alekpopovic.com/threat_Intelligence/),
   search, Ruby API reference and [public Wiki](https://github.com/alekpopovic/threat_Intelligence/wiki).
   Confirm the version and changed examples on both sites.
5. **Report the result.** Include links to the updated documentation and
   Wiki. If a build, push or deployment fails, fix it and retry. If still
   blocked, identify the unfinished step and keep the documentation update
   marked incomplete.
