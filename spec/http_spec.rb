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
