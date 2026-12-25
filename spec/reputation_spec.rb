# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Reputation) do
  it "keeps missing observations unknown" do
    expect(described_class.summarize(nil)).to(eq(overall_score: nil, risk_level: "unknown"))
    client = ThreatIntelligence::Clients::VirusTotal.new
    expect(client.send(:calculate_reputation_score, {})).to(be_nil)
  end

  it "covers fractional scores at every boundary" do
    { 19.99 => "critical", 20 => "high", 49.5 => "high", 50 => "medium", 79.5 => "medium", 80 => "low" }.each do |score, level|
      expect(described_class.summarize(score, nil)[:risk_level]).to(eq(level))
    end
  end

  it "uses each provider once and averages available evidence only" do
    vt = instance_double(ThreatIntelligence::Clients::VirusTotal)
    abuse = instance_double(ThreatIntelligence::Clients::AbuseIPDB)
    allow(ThreatIntelligence::Clients::VirusTotal).to(receive(:new).and_return(vt))
    allow(ThreatIntelligence::Clients::AbuseIPDB).to(receive(:new).and_return(abuse))
    expect(vt).to(receive(:analyze_ip).once.and_return(error: "missing key"))
    expect(abuse).to(receive(:check_ip).once.and_return(abuse_confidence_score: 90))
    result = ThreatIntelligence::Service.new.analyze("8.8.8.8")
    expect(result[:reputation]).to(include(overall_score: 10, risk_level: "critical"))
  end
end
