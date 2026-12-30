# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::ScoringEngine) do
  let(:config) { ThreatIntelligence::Config.new }
  let(:engine) { described_class.new(config) }
  let(:sources) { { a: { reputation_score: 0 }, b: { reputation_score: 100 } } }

  it "reports disagreements without declaring a negative detection" do
    rep = engine.evaluate(sources)
    expect(rep).to(include(conflicting_evidence: true, confidence: 50))
    result = ThreatIntelligence::Result.new(reputation: rep)
    expect(result).to(be_suspicious)
    report = ThreatIntelligence::ReportGenerator.new.generate(result)
    expect(JSON.parse(report).dig("summary", "threat_detected")).to(be_nil)
  end

  it "supports weights, thresholds and minimum coverage" do
    config.provider_options = { a: { weight: 3 } }
    expect(engine.evaluate(sources)[:overall_score]).to(eq(25))
    config.min_sources = 2
    sources[:a][:last_analysis_date] = 1
    expect(engine.evaluate(sources)).to(include(status: "partial", overall_score: nil))
    expect(engine.evaluate(a: { error: "Timeout" })[:status]).to(eq("failed"))
  end

  it "offers a hash-compatible public result" do
    result = ThreatIntelligence.analyze("::1")
    expect(result).to(be_a(Hash))
    expect([result.confidence, result.risk_level, result.risk_score]).to(eq([0, "unknown", nil]))
    expect(result.indicators).to(be_empty)
    expect(result.providers).to(be_empty)
  end
end

RSpec.describe("Scoring coverage") do
  it "excludes context and missing keys but counts failed scoring sources" do
    engine = ThreatIntelligence::ScoringEngine.new(ThreatIntelligence::Config.new)
    sources = { virustotal: { reputation_score: 90 }, otx: { pulse_count: 3 }, misp: { attribute_count: 2 },
                abuseipdb: { status: "disabled", error: "No credentials" } }
    expect(engine.evaluate(sources)).to(include(overall_score: 90, confidence: 100, status: "success", providers_eligible: 1))
    sources[:abuseipdb] = { error: "Timeout" }
    expect(engine.evaluate(sources)).to(include(overall_score: 90, confidence: 50, status: "partial"))
  end
end

RSpec.describe("Evidence status codes") do
  it "distinguishes missing evidence, failed calls and context" do
    engine = ThreatIntelligence::ScoringEngine.new(ThreatIntelligence::Config.new)
    rep = engine.evaluate(a: { reputation_score: 50 }, b: { matched: false }, c: { error: "failure" },
      d: { reputation_score: 10, last_analysis_date: 1 }, otx: { pulse_count: 0 }, e: {})
    expect(rep[:provider_statuses]).to(eq(a: "scored", b: "unmatched", c: "failed", d: "expired",
      otx: "contextual", e: "inconclusive"))
  end

  it "exposes status codes for real and skipped lookups" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = nil
    config.provider_options = {}
    expect(ThreatIntelligence.analyze("AS1", config: config).providers.dig(:virustotal, :status)).to(eq("disabled"))
    expect(ThreatIntelligence.analyze("::1", config: config).dig(:reputation, :provider_statuses))
      .to(eq(virustotal: "skipped", abuseipdb: "skipped"))
  end
end

RSpec.describe("Score explanation") do
  it "reconstructs the score from eligible weighted contributions" do
    config = ThreatIntelligence::Config.new
    config.provider_options = { a: { weight: 3 } }
    rep = ThreatIntelligence::ScoringEngine.new(config).evaluate(a: { reputation_score: 20 },
      b: { reputation_score: 100 }, otx: { pulse_count: 1 })
    rows = ThreatIntelligence::Result.new(reputation: rep).explanation
    expect(rows.map { |r| r[:contribution] }).to(eq([15, 25, nil]))
    expect(rows.last).to(eq(provider: :otx, status: "contextual"))
  end
end

RSpec.describe("Evidence timestamps") do
  it "rejects future and malformed dates" do
    engine = ThreatIntelligence::ScoringEngine.new(ThreatIntelligence::Config.new)
    [Time.now.to_i + 3600, false, -1, "123"].each do |date|
      rep = engine.evaluate(test: { reputation_score: 100, last_analysis_date: date })
      expect(rep).to(include(status: "failed", overall_score: nil, confidence: 0))
    end
  end
end

RSpec.describe("Independent evidence metrics") do
  it "distinguishes coverage, disagreement and freshness of dated evidence" do
    engine = ThreatIntelligence::ScoringEngine.new(ThreatIntelligence::Config.new)
    rep = engine.evaluate(a: { reputation_score: 0 }, b: { reputation_score: 100, last_analysis_date: Time.now.to_i })
    expect(rep).to(include(coverage: 100, confidence: 50, evidence_quality: 100, dated_sources: 1))
    expect(engine.evaluate(a: { reputation_score: 0 })[:evidence_quality]).to(be_nil)
  end
end

RSpec.describe("Age weighting") do
  it "halves the weight after one period while preserving default behavior" do
    allow(Time).to(receive(:now).and_return(Time.at(1000)))
    config = ThreatIntelligence::Config.new
    engine = ThreatIntelligence::ScoringEngine.new(config)
    sources = { old: { reputation_score: 0, last_analysis_date: 900 }, recent: { reputation_score: 90, last_analysis_date: 1000 } }
    expect(engine.evaluate(sources)[:overall_score]).to(eq(45))
    config.evidence_half_life = 100
    expect(engine.evaluate(sources)[:overall_score]).to(eq(60))
  end
end

RSpec.describe("Scoring profiles") do
  it "uses different thresholds, minimums and independent custom settings" do
    config = ThreatIntelligence::Config.new
    engine = ThreatIntelligence::ScoringEngine.new(config)
    scores = { a: { reputation_score: 45 }, b: { reputation_score: 45 } }
    config.scoring_profile = :strict
    expect(engine.evaluate(scores.slice(:a))[:risk_level]).to(eq("unknown"))
    expect(engine.evaluate(scores)[:risk_level]).to(eq("high"))
    config.scoring_profile = :conservative
    expect(engine.evaluate(scores)[:risk_level]).to(eq("medium"))
    config.scoring_profile = :custom
    config.thresholds = [50, 60, 80]
    expect(engine.evaluate(scores)[:risk_level]).to(eq("critical"))
    expect { config.scoring_profile = :invalid }.to(raise_error(ArgumentError))
  end
end

RSpec.describe("Evidence reliability") do
  it "scales weights and rejects invalid multipliers" do
    config = ThreatIntelligence::Config.new
    config.provider_options[:a] = { reliability: 0.5 }
    result = ThreatIntelligence::ScoringEngine.new(config.validate!).evaluate(a: { reputation_score: 0 }, b: { reputation_score: 90 })
    expect(result[:overall_score]).to eq(60)
    [0, 1.1, "x"].each do |value|
      config.provider_options[:a][:reliability] = value
      expect { config.validate! }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Source groups") do
  it "counts mirrors once toward coverage, weight and quorum" do
    config = ThreatIntelligence::Config.new
    config.provider_options = { a: { source_group: :origin }, b: { source_group: "origin" } }
    config.min_sources = 2
    engine = ThreatIntelligence::ScoringEngine.new(config.validate!)
    rows = { a: { reputation_score: 10 }, b: { reputation_score: 10 } }
    expect(engine.evaluate(rows)).to include(overall_score: nil, coverage: 50, independent_sources: 1)
    expect(engine.evaluate(rows.merge(c: { reputation_score: 90 }))[:overall_score]).to eq(50)
    config.provider_options[:a][:source_group] = ""
    expect { config.validate! }.to raise_error(ArgumentError)
  end
end

RSpec.describe("Conflict escalation") do
  it "identifies opposing sources at the configured boundary" do
    config = ThreatIntelligence::Config.new
    config.conflict_threshold = 25
    rep = ThreatIntelligence::ScoringEngine.new(config.validate!).evaluate(a: { reputation_score: 25 },
      b: { reputation_score: 50 }, c: { reputation_score: 30 })
    expect(rep).to include(spread: 25, conflicting_evidence: true, conflict_sources: [:a, :b])
    config.conflict_threshold = 51
    expect { config.validate! }.to raise_error(ArgumentError)
  end
end

RSpec.describe("Scoring metadata") do
  it "records effective settings independently of later configuration changes" do
    config = ThreatIntelligence::Config.new
    result = ThreatIntelligence::ScoringEngine.new(config).evaluate({})
    config.thresholds[0] = 1
    expect(result).to include(scoring_version: "1.3", thresholds: [20, 50, 80], profile: :balanced)
  end
end

RSpec.describe("Profile comparison") do
  it "reuses the same evidence without altering the current profile" do
    config = ThreatIntelligence::Config.new
    rows = ThreatIntelligence::ScoringEngine.new(config).compare({ a: { reputation_score: 85 } })
    expect(rows.transform_values { |row| row[:risk_level] }).to eq(balanced: "low", strict: "unknown", conservative: "unknown")
    expect(config.scoring_profile).to eq(:balanced)
  end
end

RSpec.describe("Scoring contracts at partial coverage") do
  it "distinguishes a miss from a score, complements risk and explains expiry" do
    engine = ThreatIntelligence::ScoringEngine.new(ThreatIntelligence::Config.new)
    result = engine.evaluate(a: { reputation_score: 84 }, b: { matched: false, reputation_score: 99 })
    expect(result).to include(status: "partial", overall_score: 84, risk_score: 16)
    expired = engine.evaluate(a: { reputation_score: 32, last_analysis_date: 1 })
    expect(expired[:reasons]).to include("a evidence expired", "Insufficient evidence")
  end
end

RSpec.describe("Scoring 2.0") do
  it "uses independent support, reliability by type, age and calibration bounds" do
    c = ThreatIntelligence::Config.new
    c.scoring_version = "2.0"
    c.provider_options = { a: { reliability_by_type: { ip: 0.5 } }, b: { reliability: 1.0 } }
    c.calibration = ThreatIntelligence::Calibration.new([[75, true]] * 40)
    c.evidence_half_life = 100
    engine = ThreatIntelligence::ScoringEngine.new(c.validate!)
    sources = { a: { reputation_score: 30 }, b: { reputation_score: 60 } }
    ip = engine.evaluate_for(:ip, sources)
    expect(ip).to include(overall_score: 50, coverage: 100, confidence: 75, scoring_version: "2.0")
    expect(ip.dig(:calibration, :interval_95)).to eq([91.24, 100.0])
    expect(engine.evaluate_for(:domain, sources)[:confidence]).to eq(100)
    expect(engine.evaluate_for(:ip, a: { reputation_score: 30, last_analysis_date: Time.now.to_i - 100 })[:confidence]).to be_within(1).of(25)
    c.provider_options[:a][:reliability_by_type][:ip] = -1
    expect { c.validate! }.to raise_error(ArgumentError)
  end
end
