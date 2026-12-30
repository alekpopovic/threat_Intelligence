# frozen_string_literal: true

RSpec.describe("Provider boundaries") do
  let(:config) { ThreatIntelligence::Config.new }

  it "never calls disabled or offline adapters" do
    config.virustotal_api_key = nil
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    expect(client.analyze_domain("one.test")[:status]).to eq("disabled")
    expect(client.analyze_url("https://one.test/")[:status]).to eq("disabled")
    config.provider_options[:urlhaus] = { enabled: false, key: "fixture" }
    feed = ThreatIntelligence::Clients::Feed.new(config: config, provider: :urlhaus)
    expect(feed.lookup(:url, "https://one.test/")[:status]).to eq("disabled")
    config.provider_options[:urlhaus][:enabled] = true
    config.offline = true
    expect(feed.lookup(:url, "https://one.test/")).to be_empty
    expect(client.send(:fetch_with_cache, "one") { raise "unexpected" }).to be_empty
  ensure
    client&.close
    feed&.close
  end

  it "handles Redis misses, writes and deletes without using real network connections" do
    redis = double(get: nil, setex: "OK", del: 1, close: nil)
    allow(Redis).to receive(:new).and_return(redis)
    config.redis_url = "redis://localhost"
    config.distributed = true
    client = ThreatIntelligence::Clients::BaseAPI.new(config: config)
    cache = ThreatIntelligence::Cache.new(config: config)
    expect(cache.get("key")).to be_nil
    expect(cache.set("key", {})).to eq("OK")
    expect(cache.delete("key")).to eq(1)
    expect(client.send(:fetch_with_cache, "key") { { error: "failure" } }).to include(error: "failure")
    expect { client.send(:exchange, URI("http://example.test"), {}, nil) }.to raise_error(ThreatIntelligence::Clients::ConfigurationError)
  ensure
    client&.close
    cache&.close
  end

  it "detects a mismatched indicator and malformed provider data" do
    cases = { urlhaus: { query_status: "ok", url_status: "online", url: "other" },
              phishtank: { results: { url: "other", in_database: true } }, misp: { response: false } }
    cases.each do |name, response|
      config.provider_options[name] = { enabled: true, key: "fixture", endpoint: "https://example.test" }
      client = ThreatIntelligence::Clients::Feed.new(provider: name, config: config)
      stub_request(:post, %r{https://}).to_return(body: response.to_json)
      expect(client.lookup(:url, "https://one.test/")[:error_type]).to eq("InvalidResponseError")
      client.close
    end
  end

  it "accepts matching digest aliases and rejects nonobject responses" do
    config.virustotal_api_key = "fixture"
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    digest = "a" * 32
    stub_request(:get, %r{/files/}).to_return(body: { data: { id: "canonical", attributes: { md5: digest, last_analysis_stats: { harmless: 1 } } } }.to_json)
    expect(client.indicator(:hash, digest)[:reputation_score]).to eq(100)
    stub_request(:get, %r{/domains/}).to_return(body: "[]")
    expect(client.analyze_domain("example.test")[:error_type]).to eq("InvalidResponseError")
  ensure
    client&.close
  end
end

RSpec.describe("Checker isolation") do
  it "sanitizes adapter exceptions in both standalone checkers" do
    adapter = double
    allow(adapter).to receive(:analyze_domain).and_raise(IOError, "SECRET")
    allow(adapter).to receive(:analyze_ip).and_raise(IOError, "SECRET")
    allow(ThreatIntelligence.logger).to receive(:error)
    domain = ThreatIntelligence::Checkers::DomainReputation.new(vt_client: adapter)
    ip = ThreatIntelligence::Checkers::IPReputation.new(vt_client: adapter, abuse_client: adapter)
    expect(domain.check("example.org")).to eq(error: "Lookup failed", domain: "example.org")
    expect(ip.check("8.8.8.8")).to eq(error: "Lookup failed", ip: "8.8.8.8")
  end

  it "preserves completed results when DNS fails and maps MX records" do
    checker = ThreatIntelligence::Checkers::DomainReputation.new(vt_client: double)
    resolver = double(getaddresses: [], getresources: [double(exchange: "mx.example.org")], close: nil)
    allow(resolver).to receive(:timeouts=)
    allow(Resolv::DNS).to receive(:new).and_return(resolver)
    expect(checker.check("example.org", vt: {})[:dns_info][:mx_records]).to eq(["mx.example.org"])
    allow(Resolv::DNS).to receive(:new).and_raise(IOError)
    expect(checker.check("example.org", vt: {})[:dns_info]).to eq(error: "Lookup failed")
  end
end

RSpec.describe("Provider input validation") do
  it "rejects malformed optional identities without caching a clean verdict" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "fixture"
    config.cache_store = :memory
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    url = "https://example.test/"
    stats = { last_analysis_stats: { harmless: 1 } }
    responses = [{ id: false, attributes: stats }, { attributes: stats.merge(url: nil) }, { attributes: stats.merge(url: url) }]
    request = stub_request(:get, %r{/urls/}).to_return(*responses.map { |data| { body: JSON.generate(data: data) } })
    2.times { expect(client.analyze_url(url)).to include(error_type: "InvalidResponseError") }
    expect(client.analyze_url(url)).to include(reputation_score: 100)
    expect(request).to have_been_requested.times(3)
  ensure
    client&.close
  end

  it "reports invalid numeric options consistently" do
    config = ThreatIntelligence::Config.new
    config.timeout = Complex(1, 2)
    expect { config.validate! }.to raise_error(ArgumentError)
    config.timeout = 1
    config.provider_options[:virustotal] = { weight: Complex(1, 1) }
    expect { config.validate! }.to raise_error(ArgumentError)
  end
end
