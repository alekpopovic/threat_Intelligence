# frozen_string_literal: true

RSpec.describe("Provider controls") do
  let(:config) { ThreatIntelligence::Config.new }

  it "honors disabled flags even with keys" do
    config.virustotal_api_key = config.abuseipdb_api_key = "fixture"
    config.provider_options = [:virustotal, :abuseipdb, :greynoise].to_h { |name| [name, { enabled: false, key: "fixture" }] }
    config.cache_store = :memory
    expect(Net::HTTP).not_to(receive(:new))
    row = ThreatIntelligence.analyze("8.8.8.8", config: config)
    expect(row.dig(:reputation, :provider_statuses)).to(eq(virustotal: "disabled", abuseipdb: "disabled"))
    expect(ThreatIntelligence::CLI.send(:providers, config).values).to(all(be(false)))
  end
end

RSpec.describe("Provider identity") do
  it "does not score unrelated indicators" do
    { malwarebazaar: [:hash, "a" * 64, { sha256_hash: "b" * 64 }],
      threatfox: [:domain, "one.test", { ioc: "another.test" }] }.each do |name, (type, value, record)|
      config = ThreatIntelligence::Config.new
      config.provider_options = { name => { enabled: true, key: "fixture" } }
      config.cache_store = :memory
      stub_request(:post, %r{abuse.ch}).to_return(body: { query_status: "ok", data: [record] }.to_json)
      client = ThreatIntelligence::Clients::Feed.new(config: config, provider: name)
      expect(client.lookup(type, value)).to(include(matched: false, reputation_score: nil))
      client.close
    end
  end
end

RSpec.describe("URL lookup identity") do
  it "accepts a canonical ID when the returned URL matches" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "fixture"
    config.cache_store = :memory
    url = "https://example.org/"
    data = { id: "a" * 64, attributes: { url: url, last_analysis_stats: { harmless: 1 } } }
    stub_request(:get, %r{/urls/}).to_return(body: { data: data }.to_json)
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    expect(client.analyze_url(url)).to(include(reputation_score: 100))
    expect(client.analyze_url("#{url}different")).to(have_key(:error))
  ensure
    client&.close
  end
end

RSpec.describe("HTTP identity contracts") do
  let(:config) do
    ThreatIntelligence::Config.new.tap do |c|
      c.virustotal_api_key = c.abuseipdb_api_key = "fixture"
      c.cache_store = :memory
    end
  end

  it "accepts an alternate file hash only when the requested digest matches" do
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    attrs = { md5: "a" * 32, last_analysis_stats: { malicious: 1 } }
    payload = { data: { id: "b" * 64, attributes: attrs } }
    stub_request(:get, %r{/files/}).to_return(body: payload.to_json)
    expect(client.indicator(:hash, "a" * 32)).to(include(reputation_score: 0))
    expect(client.indicator(:hash, "c" * 32)).to(include(error_type: "InvalidResponseError"))
  ensure
    client&.close
  end

  it "rejects a mismatched address before scoring" do
    client = ThreatIntelligence::Clients::AbuseIPDB.new(config: config)
    payload = { data: { ipAddress: "8.8.8.8", abuseConfidenceScore: 100 } }
    stub_request(:get, %r{/api/v2/check}).to_return(body: payload.to_json)
    expect(client.check_ip("1.1.1.1")).to(include(error_type: "InvalidResponseError"))
    expect(client.check_ip("8.8.8.8")).to(include(abuse_confidence_score: 100))
  ensure
    client&.close
  end
end
