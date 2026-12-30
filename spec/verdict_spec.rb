# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Result) do
  def row(level, conflict: false)
    described_class.new(reputation: { risk_level: level, conflicting_evidence: conflict }, status: "success")
  end

  it "separates execution status from verdict" do
    expect(%w[low medium high critical unknown].map { |level| row(level).verdict })
      .to(eq([:low_risk, :suspicious, :malicious, :malicious, :unknown]))
    result = row("high", conflict: true)
    expect(result.verdict).to(eq(:inconclusive))
    expect(result).not_to(be_malicious)
    expect(result).to(be_suspicious)
    report = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(result))
    expect(report["summary"]).to(include("status" => "success", "verdict" => "inconclusive", "threat_detected" => nil))
  end

  it "requests review of ambiguous or partial results" do
    expect(row("low").requires_review?).to(be(false))
    expect(row("high", conflict: true).requires_review?).to(be(true))
    expect(row("unknown").requires_review?).to(be(true))
    partial = row("low")
    partial[:status] = "partial"
    expect(partial.requires_review?).to(be(true))
  end
end

RSpec.describe(ThreatIntelligence::Decision) do
  it "prioritizes explicit policy and flags ambiguous evidence" do
    decision = described_class.new(policy: "block", reputation: { risk_level: "critical" })
    expect(decision.threat_detected).to(be(true))
    expect(decision.requires_review?).to(be(false))
    expect(described_class.new(reputation: { conflicting_evidence: true }).threat_detected).to(be_nil)
  end
end

RSpec.describe("Decision reasons") do
  it "retains simultaneous reasons and explicit policy overrides" do
    row = ThreatIntelligence::Result.new(status: "partial", reputation: { risk_level: "high", conflicting_evidence: true },
      classification: { classification: "suspicious" })
    expect(row.decision_reasons).to eq(%w[risk_high provider_conflict url_warning incomplete_analysis])
    row[:policy] = "block"
    expect(row.decision_reasons).to eq(["policy_block"])
  end
end

RSpec.describe("Explicit allow policy") do
  it "takes precedence even when other evidence disagrees" do
    decision = ThreatIntelligence::Decision.new(policy: "allow", reputation: { risk_level: "high", conflicting_evidence: true })
    expect(decision.verdict).to eq(:low_risk)
  end
end
