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
