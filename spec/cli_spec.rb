# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::CLI) do
  it "prints JSON for a single local IP" do
    expect { described_class.run(["check", "::1"]) }.to(output(/"threat_detected": null/).to_stdout)
  end

  it "counts unknown results and invalid inputs in the bulk JSON" do
    results = ThreatIntelligence::Service.new.bulk_analyze(["::1", "invalid"])
    report = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(results))
    expect(report["summary"]).to(include("unknown" => 1, "errors" => 1))
    expect(report["summary"].values.sum).to(eq(report["total_analyzed"]))
  end

  it "does not expose credentials" do
    allow(ThreatIntelligence.config).to(receive(:redis_url).and_return("redis://:secret@localhost"))
    expect { described_class.run(["config"]) }.not_to(output(/secret/).to_stdout)
  end
end
