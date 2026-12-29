# frozen_string_literal: true

RSpec.describe("Bulk result isolation") do
  let(:config) { ThreatIntelligence::Config.new.tap { |settings| settings.offline = true } }
  let(:service) { ThreatIntelligence::Service.new(config: config) }

  after { service.close }

  it "looks up a duplicate once and isolates nested values before yielding" do
    expect(service).to(receive(:analyze).once.and_call_original)
    first, second = service.bulk_analyze(["example.org"] * 2)
    first[:reputation][:reasons].clear
    first[:domain].replace("changed")
    expect(second[:domain]).to(eq("example.org"))
    expect(second[:reputation][:reasons]).to(eq(["Insufficient evidence"]))
    expect(second.risk_level).to(eq("unknown"))
  end
end
