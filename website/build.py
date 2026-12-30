"""Build Pages and a Wiki checkout from one manual. Run from the repository root."""
import html
import json
import re
import shutil
import zipfile
from pathlib import Path

import markdown
from markdown.extensions.toc import slugify_unicode

repo = "https://github.com/alekpopovic/threat_Intelligence"
raw = repo.replace("github.com", "raw.githubusercontent.com") + "/main/"
base = "https://www.alekpopovic.com/threat_Intelligence/"
site = Path("tmp/site")
wiki = Path("tmp/wiki")
for folder in (site, wiki):
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
for folder in ("brand", "guide"):
    shutil.copytree(folder, site / folder)
for f in ("style.css", "app.js"):
    shutil.copy("website/" + f, site)
shutil.copytree("doc/api", site / "api")
version = re.search(r'VERSION = "(.+)"', Path("lib/threat_intelligence/version.rb").read_text())[1]
manual = Path("guide/Manual.md").read_text()
intro, *parts = re.split(r"(?=^##+ )", manual, flags=re.M)


def slug(title, separator="-"):
    return slugify_unicode(title, separator)


sections = {slug(s.splitlines()[0].lstrip("# ")): s for s in parts}
groups = [
    ("Start", "box", "Installation", "installation installing-from-git-or-a-local-build"),
    ("Command-line", "terminal", "Command line", "cli local-siem-exports long-running-jobs-and-report-changes optional-history-and-audit-logging saved-settings"),
    ("Ruby", "ruby", "Ruby library", "ruby-api decision-api-and-reuse batch-reuse"),
    ("Rails", "dashboard", "Rails dashboard", "rails-engine-and-dashboard mount-in-an-existing-rails-application data-storage-and-privacy local-demonstration-and-tests persistent-rails-workspace operational-review authorization-and-organizations"),
    ("Services", "network", "HTTP API & jobs", "optional-rack-api-and-cli-image api-v2 optional-delivery optional-integrations"),
    ("Privacy", "shield", "Privacy & providers", "privacy-defaults url-and-job-privacy provider-configuration provider-status-codes authorized-provider-checks"),
    ("Feeds", "box", "Local feeds & STIX", "local-indicators-and-automation recovering-a-large-import stix-and-taxii managed-local-snapshots postgresql-feed-storage feed-automation-and-maintenance"),
    ("Scores", "chart", "Reading results", "interpretation scoring-profiles-and-freshness independent-sources-and-profile-comparison decision-rules-and-calibration scoring-20-preview evidence-correlation optional-local-signal-model local-model-releases-and-feedback"),
    ("Benchmarks", "chart", "Benchmarks", "classifier-regression-data mixed-sqlite-workload"),
    ("Operations", "terminal", "Operations", "operations monitoring-and-audit-integrity large-installations"),
    ("Upgrade", "box", "Upgrade guides", "upgrading-to-40 upgrading-from-20-to-30 migrating-to-20"),
    ("Development", "ruby", "Development", "development"),
    ("Srpski", "book", "Vodič na srpskom", "srpski"),
]
sections["srpski"] = "## " + Path("README.sr.md").read_text().split("# ", 1)[1].replace("](guide/Manual.md#", "](#").replace("](guide/Manual.md)", "](" + base + "Start.html)").replace("](guide/", "](")
dest = {key: name for name, _, _, keys in groups for key in keys.split()}
assert set(dest) == set(sections), set(dest) ^ set(sections)
sections['classifier-regression-data'] = '## Classifier regression data\n\n![Historical recall and false alarms](../brand/recall.svg)\n\n' + sections['classifier-regression-data'].split('\n', 1)[1]
sections['installation'] = intro.split('\n',1)[1] + sections['installation']
header = f"[![ThreatIntelligence]({raw}brand/banner.png)]({base})\n\n"
links = f"[Documentation]({base}) · [Repository]({repo}) · [Ruby API]({base}api/) · [RubyGems](https://rubygems.org/gems/threat_intelligence)"
home = header + links + "\n\n## Start offline\n\n```sh\ngem install threat_intelligence\nthreat_intelligence check example.org --offline --summary\n```\n\nAn unknown verdict needs review. [Read the limitations](Benchmarks) before making decisions.\n\n## Guides\n\n"
side = f"**[ThreatIntelligence {version}](Home)**\n\n"
nav = ""
index = []
template = Path("website/template.html").read_text()


def render(name, title, body):
    page = template.replace("@title", html.escape(title)).replace("@version", version)
    page = page.replace("@repo", repo).replace("@base", base).replace("@lang", "sr-Latn" if name == "Srpski" else "en")
    (site / (name + ".html")).write_text(page.replace("@content", body))


def convert(source, is_wiki):
    def resolve(match):
        url = match[1]
        if url.startswith("#"):
            target = dest[url[1:]]
            url = (repo + "/wiki/" + target if is_wiki else target + ".html") + url
        elif url.startswith("../"):
            url = (raw if url.endswith(".svg") else repo + "/blob/main/") + url[3:] if is_wiki or not url.endswith(".svg") else url[3:]
        elif url.endswith(".png"):
            url = (raw if is_wiki else "") + "guide/" + url
        return "](" + url + ")"
    return re.sub(r"\]\((?!https?:)([^)]+)\)", resolve, source)


for name, icon, title, keys in groups:
    nav += f'<a href="{name}.html"><img width="19" alt="" src="brand/icons/{icon}.svg">{html.escape(title)}</a>'
    side += f"- [{title}]({name})\n"
    home += f"- [{title}]({name}) · " + " / ".join(sections[k].splitlines()[0].strip("# ") for k in keys.split()[1:4]) + "\n"
for i, (name, icon, title, keys) in enumerate(groups):
    source = "\n\n".join(sections[k].strip() for k in keys.split())
    source = re.sub(r"^### ", "## ", source, flags=re.M)
    target = groups[(i+1) % len(groups)]
    (wiki / (name + ".md")).write_text(header + convert(source, True) + f"\n\n---\n\n[Home](Home) · [{target[2]} →]({target[0]})\n")
    md = markdown.Markdown(extensions=["fenced_code", "tables", "toc", "sane_lists"], extension_configs={"toc": {"slugify": slug}})
    content = md.convert(convert(source, False))
    for h in md.toc_tokens:
        excerpt = content.split('id="' + h['id'] + '"',1)[1].split('<h2',1)[0]
        index.append([name + ".html#" + h["id"], title, h["name"], html.unescape(re.sub('<[^>]*>', ' ', excerpt))])
    content = content.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")
    article = f'<div class="layout"><aside>{nav}</aside><article><div class="tag">GUIDE {i+1:02} / {len(groups)}</div><h1>{html.escape(title)}</h1>{md.toc if len(md.toc_tokens)>1 else ""}{content}<a class="next" href="{target[0]}.html">{target[2]} →</a></article></div>'
    render(name, title, article)
(wiki / "Home.md").write_text(home.replace(" · \n","\n") + f"\n![Rails dashboard]({raw}guide/dashboard.png)\n")
(wiki / "_Sidebar.md").write_text(side)
(wiki / "_Footer.md").write_text(links)
(site / "search.json").write_text(json.dumps(index, ensure_ascii=False))
cards = ""
for (name, icon, title, _), desc in zip(groups[1:4], ["Check one indicator or stream a list into a report.", "Build decision rules and reuse connections across lookups.", "Assign alerts, review evidence and manage access."]):
    cards += f'<a class="card" href="{name}.html"><img src="brand/icons/{icon}.svg" alt="" width="32"><h3>{title} ↗</h3>{desc}</a>'
render("index", "ThreatIntelligence", Path("website/home.html").read_text().replace("@cards", cards).replace("@version", version))
print(len(index), "search sections,", len(groups), "guides")

# YARD embeds the root README in its own subdirectory.
for page in ("index.html", "file.README.html"):
    path = site / "api" / page
    body = path.read_text().replace('src="brand/', 'src="../brand/').replace('src="guide/', 'src="../guide/')
    body = re.sub(r'href="(guide/Manual.md)#([^"]+)"', lambda m: f'href="../{dest[m[2]]}.html#{m[2]}"', body)
    body = body.replace('href="guide/Manual.md"', 'href="../Start.html"')
    body = re.sub(r'href="((?:guide|brand|benchmark)/[^"]*|[\w.]+\.(?:txt|md|gemspec))"', r'href="' + repo + r'/blob/main/\1"', body)
    body = re.sub(r'<pre class="code mermaid">.*?</pre>', '<p>Indicator → normalization → local rules and optional providers → scoring → report or review.</p>', body, flags=re.S)
    path.write_text(body.replace('</head>', '<style>#filecontents img{max-width:100%}</style></head>'))

# Wiki navigation must also work from the bare /wiki URL.
for page in wiki.glob("*.md"):
    body = re.sub(r"\]\(([A-Za-z-]+)\)", r"](" + repo + r"/wiki/\1)", page.read_text())
    page.write_text(body)

render("Brand", "Brand kit", Path("website/brand.html").read_text())
with zipfile.ZipFile(site / "threat-intelligence-brand.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    for asset in sorted(Path("brand").rglob("*")):
        if asset.is_file():
            archive.write(asset)
    archive.write("LICENSE.txt")

for page in site.glob("*.html"):
    for href in re.findall(r'(?:href|src)="([^"]+)"', page.read_text()):
        if href.startswith(("https://", "http://", "mailto:")):
            continue
        filename, _, anchor = href.partition("#")
        target = site / filename if filename else page
        if target.is_dir():
            target /= "index.html"
        assert target.exists(), (page, href)
        if anchor:
            assert f'id="{anchor}"' in target.read_text(), (page, href)
