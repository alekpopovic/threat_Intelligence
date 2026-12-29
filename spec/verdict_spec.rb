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
    report = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(result))
    expect(report["summary"]).to(include("status" => "success", "verdict" => "inconclusive", "threat_detected" => nil))
  end
end
