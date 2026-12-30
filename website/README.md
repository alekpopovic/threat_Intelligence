# Publishing documentation

Edit [the manual](../guide/Manual.md) and [the Serbian guide](../README.sr.md). When adding or renaming sections update the heading identifiers in `groups` in `build.py`. The build checks coverage and local links.

From the repository root with Bundler dependencies installed, run

```sh
python3 -m venv tmp/docs-env
tmp/docs-env/bin/pip install -r website/requirements.txt
bundle exec yard doc
tmp/docs-env/bin/python website/build.py
python3 -m http.server 8000 --bind 127.0.0.1 --directory tmp/site
```

GitHub Actions publishes Pages on changes to the site, manual, brand or library. The Wiki is a separate repository. To refresh it, clone `git@github.com:alekpopovic/threat_Intelligence.wiki.git` to a fresh directory, copy `tmp/wiki/*.md` there, review the diff for edits made in the web interface, commit and push to `master`.
