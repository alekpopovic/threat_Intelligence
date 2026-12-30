# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Rules) do
  it "requires all conditions while preserving local policies and conflicting verdicts" do
    config = ThreatIntelligence::Config.new
    config.offline = true
    config.rules = described_class.new([{ name: "limited", confidence_below: 50, sources_below: 2, action: :flag }])
    result = ThreatIntelligence.analyze("example.test", config: config)
    expect(result.verdict).to eq(:suspicious)
    expect(result.decision_reasons).to include("rule_limited")
    expect(result.requires_review?).to be(true)
    result[:reputation][:conflicting_evidence] = true
    expect(result.verdict).to eq(:inconclusive)
    config.allowlist = ["example.test"]
    expect(ThreatIntelligence.analyze("example.test", config: config).verdict).to eq(:low_risk)
    expect { described_class.new([{ action: :allow }]) }.to raise_error(ArgumentError)
    expect { described_class.new([{ name: "none", action: :review }]) }.to raise_error(ArgumentError)
  end
end

RSpec.describe("Rule simulation") do
  it "leaves the recorded result unchanged at the threshold" do
    row = ThreatIntelligence::Result.new(status: "success", reputation: { risk_score: 12, risk_level: "low" })
    rules = ThreatIntelligence::Rules.new([{ name: "manual", risk_at_least: 12, action: :review }])
    expect(rules.simulate(row)).to include(verdict: :low_risk, requires_review: true)
    expect(row.requires_review?).to be(false)
    expect(row).not_to have_key(:rule_matches)
  end
end
