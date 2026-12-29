# frozen_string_literal: true

RSpec.describe("HTTP resilience") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:client) { ThreatIntelligence::Clients::VirusTotal.new(config: config) }
  let(:url) { "https://www.virustotal.com/api/v3/domains/example.org" }

  before do
    config.virustotal_api_key = "fixture"
    config.redis_url = nil
  end

  it "respects Retry-After and retries read-only lookups" do
    stub_request(:get, url).to_return(status: 429, headers: { "Retry-After" => "2" })
      .then.to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"harmless":1}}}}')
    expect(client).to(receive(:sleep).with(2))
    expect(client.analyze_domain("example.org")[:reputation_score]).to(eq(100))
    client.close
  end

  it "stops on a large body" do
    config.max_response_bytes = 4
    stub_request(:get, url).to_return(body: "012345")
    expect(client.analyze_domain("example.org")[:error]).to(eq("Response too large"))
  end

  it "opens the circuit on long provider cooldowns" do
    stub_request(:get, url).to_return(status: 429, headers: { "Retry-After" => "90" })
    2.times { client.analyze_domain("example.org") }
    expect(a_request(:get, url)).to(have_been_made.once)
  end
end

RSpec.describe("Synthetic playback") do
  it "parses a domain response without live DNS or credentials" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "fixture"
    config.cache_store = :memory
    resolver = double(getaddresses: [], getresources: [], close: nil)
    allow(resolver).to(receive(:timeouts=))
    allow(Resolv::DNS).to(receive(:new).and_return(resolver))
    VCR.use_cassette("domain") do
      result = ThreatIntelligence.analyze("example.org", config: config)
      expect(result.risk_score).to(eq(25))
      expect(result[:dns_info][:mx_records]).to(be_empty)
    end
  end
end

RSpec.describe("Transport errors") do
  [[Net::OpenTimeout, "ProviderTimeout"], [SocketError, "NetworkError"]].each do |error, type|
    it "maps #{error} without leaking details" do
      config = ThreatIntelligence::Config.new
      config.virustotal_api_key = "fixture"
      config.cache_store = :memory
      config.retries = 0
      client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
      stub_request(:get, %r{/domains/}).to_raise(error.new("SECRET"))
      result = client.analyze_domain("example.org")
      expect(result[:error_type]).to(eq(type))
      expect(result.to_json).not_to(include("SECRET"))
    ensure
      client&.close
    end
  end
end

RSpec.describe("Retry jitter") do
  it "spreads local retry delays and honors explicit cooldowns" do
    client = ThreatIntelligence::Clients::VirusTotal.new
    allow(client).to(receive(:rand).and_return(0.0, 0.5))
    expect(client.send(:retry_delay, nil, 1)).to(eq(0.1))
    expect(client.send(:retry_delay, nil, 1)).to(be_within(0.0001).of(0.15))
    expect(client.send(:retry_delay, "7", 2)).to(eq(7))
  ensure
    client&.close
  end
end
