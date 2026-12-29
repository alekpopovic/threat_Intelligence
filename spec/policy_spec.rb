# frozen_string_literal: true

RSpec.describe("Local policy") do
  let(:config) { ThreatIntelligence::Config.new.tap { |c| c.offline = true } }

  it "canonicalizes entries and gives blocks precedence" do
    config.allowlist = ["Example.ORG.", "8.8.8.8", "BÜCHER.example"]
    config.blocklist = ["::ffff:8.8.8.8", "2001:0db8::1"]
    service = ThreatIntelligence::Service.new(config: config)
    expect(service.analyze("example.org")[:policy]).to(eq("allow"))
    expect(service.analyze("xn--bcher-kva.example")[:policy]).to(eq("allow"))
    expect(service.analyze("8.8.8.8")[:policy]).to(eq("block"))
    expect(service.analyze("https://[2001:db8::1]/")[:policy]).to(eq("block"))
  ensure
    service&.close
  end
end
