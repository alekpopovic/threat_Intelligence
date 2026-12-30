# frozen_string_literal: true

require_relative "../benchmark/classifier"

RSpec.describe(ClassifierBenchmark) do
  it "guards each cohort against regressions without requiring current mistakes" do
    metrics = described_class.run
    { "international" => [0, 0], "brand" => [0, 2], "search" => [2, 0], "address" => [0, 0] }.each do |group, (fp, fn)|
      values = metrics.fetch(group)
      expect(values.values_at(:tp, :fp, :tn, :fn).sum).to(eq(12))
      expect(values[:fp]).to(be <= fp)
      expect(values[:fn]).to(be <= fn)
    end
    expect(metrics.fetch("search")[:recall]).to(be_nil)
    expect(metrics.fetch("total")[:f1]).to(be >= 0.8889)
  end
end

RSpec.describe(URLsV2) do
  it "generates unique, disjoint, labeled test cases" do
    rows = described_class.rows
    urls = rows.map { |row| row["url"] }
    expect(urls.uniq.size).to(eq(2400))
    expect(urls & CSV.read(File.expand_path("../benchmark/urls_v1.csv", __dir__), headers: true)["url"]).to(be_empty)
    expect(rows.map { |row| row["label"] }.tally).to(eq("ordinary" => 1440, "suspicious" => 960))
  end
end

RSpec.describe(URLsV3) do
  it "keeps the holdout distinct from development scenarios" do
    samples = described_class.rows
    expect(samples.map { |r| r["url"] }.uniq.size).to(eq(10_000))
    expect(samples.map { |r| r["label"] }.tally).to(eq("ordinary" => 5000, "suspicious" => 5000))
    expect(described_class.brands & URLsV2.brands).to(be_empty)
  end
end

RSpec.describe(ThreatIntelligence::URLClassifier) do
  let(:config) { ThreatIntelligence::Config.new }
  let(:classifier) { described_class.new(config: config) }

  it "keeps exact brand ownership independent of list order without hiding other signals" do
    config.brands = %w[amber ember]
    expect(classifier.classify("https://ember.test/")[:risk_score]).to eq(0)
    expect(classifier.classify("https://ember.test/malware")[:risk_score]).to eq(25)
  end
end

RSpec.describe("Educational context") do
  it "discounts decoded tutorial paths but keeps hostname evidence" do
    classifier = ThreatIntelligence::URLClassifier.new
    expect(classifier.classify("https://example.test/tutorials/%76irus")[:risk_score]).to eq(10)
    expect(classifier.classify("https://virus.test/tutorials/virus")[:risk_score]).to eq(25)
  end
end

RSpec.describe("Brand actions") do
  it "checks whole actions on either side without matching unrelated fragments" do
    config = ThreatIntelligence::Config.new
    config.brands = ["orbit"]
    classifier = ThreatIntelligence::URLClassifier.new(config: config)
    %w[orbit-recovery resetorbit orbitaccount].each do |label|
      expect(classifier.classify("https://#{label}.test")[:risk_score]).to eq(35)
    end
    expect(classifier.classify("https://orbitfest.test")[:risk_score]).to eq(0)
  end
end

RSpec.describe(URLsV4) do
  it "uses new brands and 50,000 unique samples with equal cohorts" do
    expect(described_class.brands & (URLsV2.brands + URLsV3.brands)).to be_empty
    rows = described_class.rows
    expect(rows.map { |r| r.fetch("url") }.uniq.size).to eq(50_000)
    expect(rows.count { |r| r.fetch("label") == "ordinary" }).to eq(25_000)
  end
end

RSpec.describe(URLsV5) do
  it "keeps the 100,000 new fixtures disjoint and balanced" do
    expect(described_class.brands & (URLsV2.brands + URLsV3.brands + URLsV4.brands)).to be_empty
    rows = described_class.rows
    labels = Hash.new(0)
    urls = rows.map do |row|
      labels[row.fetch("label")] += 1
      row.fetch("url")
    end
    expect(urls.uniq.size).to eq(100_000)
    expect(labels).to eq("ordinary" => 50_000, "suspicious" => 50_000)
  end
end

require_relative "../benchmark/phiusiil"

RSpec.describe(PhiUSIIL) do
  it "interprets zero as phishing and counts rejected inputs separately" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "sample.csv")
      File.write(file, "URL,label\nhttps://example.test/,1\nhttps://example.test/virus,0\ninvalid,0\n")
      expect(described_class.evaluate(file)).to include(tp: 1, tn: 1, rejected_phishing: 1)
    end
  end
end

RSpec.describe(PhiUSIIL) do
  it "keeps sibling hosts together and accounts for each row once" do
    Tempfile.create(["sample", ".csv"]) do |file|
      file.write("URL,label\nhttps://shop.example.org/a,1\nhttp://other.example.org/b,0\nbad,0\n")
      file.flush
      groups = %w[development holdout].map { |subset| described_class.partition({ registered_domain: "example.org" }, subset) }
      expect(groups.uniq.size).to eq(1)
      expect(described_class.evaluate(file.path, subset: groups.first)).to include(tn: 1, fn: 1)
      expect(described_class.evaluate(file.path)).to include(rejected_phishing: 1)
      expect { described_class.evaluate(file.path, subset: "missing") }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Independent classifier measurements") do
  it "balances both cohort counts against the original class sizes including parse failures" do
    history = JSON.parse(File.read(File.expand_path("../benchmark/results.json", __dir__)))
    history.each_value do |sets|
      next unless sets.key?("phiusiil_holdout")

      total = sets.fetch("phiusiil")
      total.each do |key, value|
        expect(sets.fetch("phiusiil_holdout").fetch(key) + sets.fetch("phiusiil_development").fetch(key)).to eq(value)
      end
      expect(total.values_at("tp", "fn", "rejected_phishing").sum).to eq(100_945)
      expect(total.values_at("tn", "fp", "rejected_legitimate").sum).to eq(134_850)
    end
  end
end

RSpec.describe("Expanded URL review") do
  it "separates optional signals from the account warning and avoids IDN separator artifacts" do
    config = ThreatIntelligence::Config.new
    classifier = ThreatIntelligence::URLClassifier.new(config: config)
    host = "https://shop1234.example.org"
    expect(classifier.classify(host)[:risk_score]).to eq(0)
    expect(classifier.classify("#{host}/login")[:indicators]).to include("Account prompt on complex host")
    config.expanded_warnings = true
    expect(classifier.classify(host)[:classification]).to eq("suspicious")
    expect(classifier.classify("http://a.b.example.org")[:indicators]).to include("Nested subdomains over HTTP")
    expect(classifier.classify("https://bücher.example.org")[:risk_score]).to eq(0)
    expect(classifier.classify("https://www.shop1234.org")[:risk_score]).to eq(0)
    config.expanded_warnings = 1
    expect { config.validate! }.to raise_error(ArgumentError)
  end

  it "accounts for both partitions and rejected samples in one offline pass" do
    Tempfile.create(["sample", ".csv"]) do |file|
      file.write("URL,label\nhttps://shop1234.example.org/,0\ninvalid,0\nhttps://example.net/,1\n")
      file.flush
      reports = PhiUSIIL.evaluate(file.path, subset: "split", expanded: true)
      expect(reports.fetch("all")).to eq(PhiUSIIL.evaluate(file.path, expanded: true))
      expect(reports.fetch("all")).to include(tp: 1, tn: 1, rejected_phishing: 1)
    end
  end
end
