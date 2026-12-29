# frozen_string_literal: true

RSpec.describe("Adapter boundaries") do
  let(:config) { ThreatIntelligence::Config.new }

  def feed(name)
    config.cache_store = :memory
    config.provider_options = { name => { enabled: true, key: "fixture" } }
    ThreatIntelligence::Clients::Feed.new(config: config, provider: name)
  end

  it "supports OTX hash, IPv4 and IPv6 and rejects missing pulse data" do
    client = feed(:otx)
    { "file" => "a" * 32, "IPv4" => "8.8.8.8", "IPv6" => "2001:db8::1" }.each do |category, target|
      stub_request(:get, %r{indicators/#{category}/}).to_return(body: "{}")
      expect(client.lookup(category == "file" ? :hash : :ip, target)).to(have_key(:error))
    end
  end

  it "rejects malformed feed responses" do
    cases = [
      [:greynoise, :ip, { ip: "8.8.8.8", classification: "malicious" }],
      [:malwarebazaar, :hash, {}], [:threatfox, :domain, {}],
      [:phishtank, :url, { results: { in_database: true, verified: false } }],
      [:safe_browsing, :url, { cacheDuration: "1s", threats: [{ url: "https://example.org" }] }],
    ]
    cases.each do |name, type, payload|
      stub_request(:any, %r{https://}).to_return(body: payload.to_json)
      target = { ip: "1.1.1.1", hash: "a" * 32, domain: "example.org", url: "https://example.org/" }.fetch(type)
      expect(feed(name).lookup(type, target)).to(include(error_type: "InvalidResponseError"))
    end
  end

  it "rejects missing and malformed scan fields and HTTP status errors" do
    config.virustotal_api_key = "fixture"
    config.cache_store = :null
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    [{}, { data: {} }, { data: { attributes: { last_analysis_stats: {}, categories: [] } } }].each do |payload|
      stub_request(:get, %r{/domains/}).to_return(body: payload.to_json)
      expect(client.analyze_domain("example.org")).to(include(error_type: "InvalidResponseError"))
    end
    stub_request(:get, %r{/domains/}).to_return(status: 404)
    expect(client.analyze_domain("example.org")).to(include(error_type: "HTTPError"))
    expect(client.send(:retry_delay, "bad", 0)).to(eq(1))
    expect(client.send(:retry_delay, Time.at(1).httpdate, 0)).to(eq(0))
  end

  it "handles local checker targets without external requests" do
    domain = ThreatIntelligence::Checkers::DomainReputation.new(config: config)
    ip = ThreatIntelligence::Checkers::IPReputation.new
    expect(domain.check("host.test")).to(have_key(:domain))
    expect(domain.check("invalid")).to(have_key(:error))
    expect(ip.check("invalid")).to(have_key(:error))
    expect(ip.check("::1")).to(include(is_private: true))
  end
end
