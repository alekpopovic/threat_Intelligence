# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::ReportGenerator) do
  subject(:generator) { described_class.new }

  let(:rows) do
    config = ThreatIntelligence::Config.new
    config.offline = true
    ThreatIntelligence::Service.new(config: config).bulk_analyze(["::1", "AS1", "a" * 32, "example.org", "https://example.org"])
  end

  it "writes machine readable formats" do
    expect(CSV.parse(generator.generate(rows, format: :csv), headers: true).size).to(eq(5))
    expect(generator.generate(rows, format: :jsonl).lines.size).to(eq(5))
    expect(YAML.safe_load(generator.generate(rows, format: :yaml))["total_analyzed"]).to(eq(5))
    objects = JSON.parse(generator.generate(rows, format: :stix))["objects"]
    expect(objects.map { |o| o["type"] }).to(eq(%w[ipv6-addr autonomous-system file domain-name url]))
  end

  it "escapes untrusted output and rejects unsupported formats" do
    expect(generator.generate({ error: "<script>" }, format: :html)).to(include("&lt;script&gt;"))
    expect(generator.generate({ error: "=SUM(A1)" }, format: :csv)).to(include("'=SUM"))
    expect { generator.generate(rows, format: :xml) }.to(raise_error(ArgumentError))
  end

  it "reports recommendations at every level" do
    %w[high critical medium low].each do |level|
      report = generator.generate({ reputation: { risk_level: level } })
      expect(JSON.parse(report)["recommendations"]).not_to(be_empty)
    end
  end
end

RSpec.describe("Bulk summary") do
  it "counts failed lookups separately from unknown results exactly once" do
    rows = [{ status: "failed", reputation: { risk_level: "unknown" } }, { error: "Invalid" },
            { status: "unknown" }, { status: "partial", reputation: { risk_level: "high" } }]
    summary = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(rows)).fetch("summary")
    expect(summary).to(include("errors" => 2, "unknown" => 1, "high" => 1))
    expect(summary.values.sum).to(eq(rows.size))
  end
end

RSpec.describe("Streaming report parity") do
  it "writes each row before requesting the next" do
    generator = ThreatIntelligence::ReportGenerator.new
    rows = [{ ip: "127.0.0.1", status: "unknown" }, { error: "invalid" }]
    %w[json csv jsonl].each do |format|
      io = StringIO.new
      input = Enumerator.new do |out|
        out << rows.first
        expect(io.string).to(include("127.0.0.1"))
        out << rows.last
      end
      generator.stream(input, io, format: format)
      expected = generator.generate(rows, format: format)
      if format == "json"
        expect(JSON.parse(io.string).except("generated_at")).to(eq(JSON.parse(expected).except("generated_at")))
      else
        expect(io.string.strip).to(eq(expected.strip))
      end
    end
  end
end

RSpec.describe("STIX 2.1 identifiers") do
  it "uses a deterministic UUIDv5 and deduplicates observables" do
    text = ThreatIntelligence::ReportGenerator.new.generate([{ domain: "example.org" }] * 2, format: :stix)
    ids = JSON.parse(text)["objects"].map { |item| item["id"] }
    expect(ids).to(eq(["domain-name--3500c14b-9bde-5393-b4e5-b260aea7e058"]))
  end
end

RSpec.describe("Redacted STIX evidence") do
  it "omits incomplete URLs instead of substituting a root URL" do
    config = ThreatIntelligence::Config.new
    config.offline = config.redact_paths = true
    rows = ThreatIntelligence.with_service(config: config) do |s|
      s.bulk_analyze(["https://example.org/private", "https://example.org/?x=1", "https://other.test/"])
    end
    expect(rows.map { |row| row[:url_redacted] }).to(eq([true, true, false]))
    bundle = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(rows, format: :stix))
    expect(bundle["objects"].map { |o| o["value"] }).to(eq(["https://other.test/"]))
  end
end

RSpec.describe("Policy recommendations") do
  it "does not recommend adding a blocked host again" do
    report = ThreatIntelligence::ReportGenerator.new.generate({ policy: "block", reputation: { risk_level: "critical" } })
    expect(JSON.parse(report)["recommendations"]).to(eq(["Already blocked by local policy"]))
  end
end

RSpec.describe("HTML reports") do
  it "renders risk, conflict and provider state without executable markup" do
    row = { domain: "<img>", status: "partial", reputation: { conflicting_evidence: true,
      provider_statuses: { test: "expired" }, risk_level: "low" } }
    html = ThreatIntelligence::ReportGenerator.new.generate([row], format: :html)
    expect(html).to(include("Risk distribution", "expired", "Review required", "inconclusive", "@media print", "&lt;img&gt;"))
    expect(html).not_to(include("<img>"))
  end
end

RSpec.describe("Markdown reports") do
  it "keeps arbitrary provider text in a single escaped table cell" do
    row = { error: "bad|\n<script>[link](test)" }
    renderer = ThreatIntelligence::ReportGenerator.new
    text = renderer.generate(row, format: :md)
    expect(text).to(eq(renderer.generate([row], format: :markdown)))
    expect(text.lines.size).to(eq(5))
    expect(text).to(include("&#124;", "&#60;script"))
    expect(text).not_to(include("[link]"))
  end
end

RSpec.describe(ThreatIntelligence::ReportComparison) do
  it "reports changes, additions and removals, keeping repeated occurrences" do
    config = ThreatIntelligence::Config.new
    config.offline = true
    generator = ThreatIntelligence::ReportGenerator.new
    before = ThreatIntelligence.analyze("example.test", config: config)
    config.blocklist = ["example.test"]
    after = ThreatIntelligence.analyze("example.test", config: config)
    rows = [after, after, ThreatIntelligence.analyze("AS99", config: config)]
    left = JSON.parse(generator.generate(before))
    right = JSON.parse(generator.generate(rows))
    expect(subject.compare(left, left)).to be_empty
    expect(subject.compare(left, right).map { |r| r[:after].size }).to eq([2, 1])
    expect(subject.compare(right, left).last[:after]).to be_empty
    expect { subject.compare({}, right) }.to raise_error(ArgumentError)
    Dir.mktmpdir do |dir|
      paths = [left, right].each_with_index.map do |report, i|
        path = File.join(dir, "#{i}.json")
        File.write(path, JSON.generate(report))
        path
      end
      expect { ThreatIntelligence::CLI.run(["compare", *paths]) }.to output(/critical/).to_stdout
    end
  end
end

RSpec.describe("HTML controls") do
  it "provides local controls with a static script and no interpolated executable content" do
    html = ThreatIntelligence::ReportGenerator.new.generate([{ error: "invalid" }, { status: "success", reputation: { risk_level: "low" } }], format: :html)
    expect(html).to include("Risk percentages", "50.0%", 'id="show-low"', 'data-risk="errors"', 'data-review="false"', "Review only")
    expect(html).to include('id="search"', 'id="sort"')
    other = ThreatIntelligence::ReportGenerator.new.generate([{ domain: "</script><script>bad()</script>" }], format: :html)
    expect(other.scan(%r{<script>.*?</script>}m)).to eq(html.scan(%r{<script>.*?</script>}m))
    expect(other).not_to include("innerHTML", "<script>bad()")
  end
end

RSpec.describe("Reputation changes") do
  it "reports contribution changes and numeric deltas in occurrence order" do
    build = lambda do |value|
      { "schema_version" => "1.0", "details" => { "schema_version" => "1.0", "ip" => "::1",
        "reputation" => { "overall_score" => value, "explanation" => [{ "provider" => "a", "contribution" => value }] } } }
    end
    delta = ThreatIntelligence::ReportComparison.new.compare(build.call(25), build.call(65)).first
    expect(delta[:changes].first).to include(score_delta: 40, fields: ["overall_score", "sources"])
  end
end

RSpec.describe("PDF reports") do
  it "paginates results and writes a binary PDF through the CLI" do
    generator = ThreatIntelligence::ReportGenerator.new
    pdf = generator.generate(Array.new(60) { { domain: "example.test", status: "unknown" } }, format: :pdf)
    expect(pdf).to start_with("%PDF-")
    expect(pdf.scan(%r{/Type /Page\b}).size).to be > 1
    Dir.mktmpdir do |dir|
      path = File.join(dir, "sample.pdf")
      ThreatIntelligence::CLI.run(["check", "example.test", "--offline", "--output", path])
      expect(File.binread(path)).to start_with("%PDF-")
    end
  end
end

RSpec.describe("GitHub Actions output") do
  it "limits job summaries to counters without rendering untrusted target text" do
    report = ThreatIntelligence::ReportGenerator.new.generate([{ domain: "SECRET", error: "bad" }], format: :github)
    expect(report).to include("1 analyzed", "1 for review", "| Errors | 1 |")
    expect(report).not_to include("SECRET")
  end
end

RSpec.describe("Comparable reports") do
  it "tracks score-only warning changes and reports specific reasons" do
    c = ThreatIntelligence::Config.new
    c.offline = true
    generator = ThreatIntelligence::ReportGenerator.new
    reports = [25, 70].map do |n|
      c.signal_weights = { "Unencrypted account access" => n }
      JSON.parse(generator.generate(ThreatIntelligence.analyze("http://example.org/login", config: c)))
    end
    expect(ThreatIntelligence::ReportComparison.new.compare(*reports).first[:changes].first[:fields]).to include("classification")
    c.rules = ThreatIntelligence::Rules.new([{ name: "thin", confidence_below: 60, action: :flag }])
    report = JSON.parse(generator.generate(ThreatIntelligence.analyze("example.org", config: c)))
    expect(report["recommendations"].join).not_to include("URL")
    expect(generator.generate({ error: "invalid" }, format: :csv)).to include(",failed,")
  end
end
