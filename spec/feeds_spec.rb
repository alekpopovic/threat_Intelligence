# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Clients::Feed) do
  let(:config) { ThreatIntelligence::Config.new }

  def feed(name)
    config.redis_url = nil
    config.provider_options[name] = { key: "fixture", enabled: true, endpoint: "https://misp.example.org" }
    described_class.new(provider: name, config: config)
  end

  {
    urlhaus: [:post, "https://urlhaus-api.abuse.ch/v1/url/", { query_status: "ok", url_status: "online" }],
    threatfox: [:post, "https://threatfox-api.abuse.ch/api/v1/", { query_status: "ok", data: [{ ioc: "https://example.org" }] }],
    malwarebazaar: [:post, "https://mb-api.abuse.ch/api/v1/", { query_status: "ok", data: [{ sha256_hash: "a" * 64 }] }],
    phishtank: [:post, "https://checkurl.phishtank.com/checkurl/", { results: { in_database: true, verified: true, valid: true } }],
    safe_browsing: [:get, %r{https://safebrowsing.googleapis.com/v5/urls:search}, { cacheDuration: "10s", threats: [{ url: "https://example.org", threatTypes: ["MALWARE"] }] }],
    greynoise: [:get, "https://api.greynoise.io/v3/community/8.8.8.8", { classification: "malicious" }],
  }.each do |name, (method, endpoint, payload)|
    it "rejects malformed #{name} evidence without a score" do
      stub_request(method, endpoint).to_return(body: '{"query_status":"ok","data":"bad","threats":true,"results":[]}')
      type = described_class::TYPES[name].last
      value = { ip: "8.8.8.8", url: "https://example.org", hash: "a" * 64 }.fetch(type)
      expect(feed(name).lookup(type, value)).to(include(error_type: "APIError"))
    end

    it "parses #{name} matches" do
      stub_request(method, endpoint).to_return(body: payload.to_json)
      type = described_class::TYPES[name].last
      value = { ip: "8.8.8.8", url: "https://example.org", hash: "a" * 64 }.fetch(type)
      expect(feed(name).lookup(type, value)).to(include(reputation_score: 0))
    end
  end

  it "does not score an empty Safe Browsing response" do
    stub_request(:get, %r{/urls:search}).to_return(body: '{"cacheDuration":"12.4s"}')
    expect(feed(:safe_browsing).lookup(:url, "https://example.org")).to(include(matched: false, reputation_score: nil))
  end

  it "retains contextual sightings without treating them as a verdict" do
    stub_request(:get, "https://otx.alienvault.com/api/v1/indicators/domain/example.org/general")
      .to_return(body: '{"pulse_info":{"count":2}}')
    expect(feed(:otx).lookup(:domain, "example.org")).to(eq(pulse_count: 2))
    stub_request(:post, "https://misp.example.org/attributes/restSearch")
      .to_return(body: '{"response":{"Attribute":[{"value":"example.org"}]}}')
    expect(feed(:misp).lookup(:domain, "example.org")).to(eq(attribute_count: 1))
  end

  it "uses the DQS zone for IP addresses" do
    resolver = double
    allow(Resolv::DNS).to(receive(:open).and_yield(resolver))
    allow(resolver).to(receive(:timeouts=))
    expect(resolver).to(receive(:getresources).with("8.8.8.8.fixture.zen.dq.spamhaus.net.", anything).and_return([]))
    expect(feed(:spamhaus).lookup(:ip, "8.8.8.8")).to(include(reputation_score: nil))
  end
end
