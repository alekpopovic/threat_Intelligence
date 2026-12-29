# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Registry) do
  let(:config) { ThreatIntelligence::Config.new }
  let(:registry) { described_class.new }
  let(:service) { ThreatIntelligence::Service.new(config: config, registry: registry) }

  it "routes MD5, SHA1 and SHA256 lookups and isolates extension failures" do
    config.virustotal_api_key = nil
    registry.register(:fixture, types: [:hash], client: double(lookup: { reputation_score: 10 }))
    broken = double
    allow(broken).to(receive(:lookup).and_raise(IOError))
    registry.register(:broken, types: [:hash], client: broken)
    [32, 40, 64].each do |size|
      result = service.analyze("A" * size)
      expect(result[:hash]).to(eq("a" * size))
      expect(result.risk_level).to(eq("critical"))
      expect(result[:status]).to(eq("partial"))
    end
  end

  it "retains only sender domains and rejects invalid ASN numbers" do
    config.offline = true
    expect(service.analyze("private@example.org").to_json).not_to(include("private@"))
    expect(service.analyze("AS123")[:asn]).to(eq("123"))
    expect(service.analyze("AS4294967296")).to(have_key(:error))
  end

  it "reads VirusTotal file and ASN context" do
    config.virustotal_api_key = "fixture"
    config.redis_url = nil
    ["files/#{"a" * 64}", "autonomous_systems/123"].each do |path|
      stub_request(:get, "https://www.virustotal.com/api/v3/#{path}").to_return(body: '{"data":{"attributes":{"country":"RS","last_analysis_stats":{"undetected":1}}}}')
    end
    ["AS123", "a" * 64].each do |input|
      expect(service.analyze(input).providers[:virustotal][:country]).to(eq("RS"))
    end
  end
end

RSpec.describe("Disabled custom providers") do
  it "never invokes a disabled extension" do
    config = ThreatIntelligence::Config.new
    config.provider_options = { custom: { enabled: false } }
    config.virustotal_api_key = nil
    client = double(lookup: {})
    expect(client).not_to(receive(:lookup))
    registry = ThreatIntelligence::Registry.new.register(:custom, types: [:hash], client: client)
    row = ThreatIntelligence.analyze("a" * 32, config: config, registry: registry)
    expect(row.providers[:custom][:status]).to(eq("disabled"))
  end
end
