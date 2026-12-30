# frozen_string_literal: true

RSpec.describe("Recovery") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:redis) { double(close: nil) }

  it "fails closed on a distributed quota outage and retries after recovery" do
    allow(Redis).to(receive(:new).and_return(redis))
    limiter = ThreatIntelligence::DistributedLimiter.new("redis://localhost", :test, 1)
    allow(redis).to(receive(:eval).and_raise(Redis::CannotConnectError))
    expect { limiter.wait_if_needed }.to(raise_error(ThreatIntelligence::Clients::CacheError))
    allow(redis).to(receive(:eval).and_return(0))
    expect { limiter.wait_if_needed }.not_to(raise_error)
  ensure
    limiter&.close
  end

  it "treats Redis read errors as misses and reuses the recovered store" do
    config.redis_url = "redis://localhost"
    allow(ThreatIntelligence.logger).to(receive(:warn))
    allow(Redis).to(receive(:new).and_return(redis))
    cache = ThreatIntelligence::Cache.new(config: config)
    allow(redis).to(receive(:get).and_raise(Redis::CannotConnectError))
    expect(cache.get("test")).to(be_nil)
    allow(redis).to(receive(:get).and_return('{"ok":true}'))
    expect(cache.get("test")).to(eq(ok: true))
  ensure
    cache&.close
  end

  it "reopens the provider after Retry-After without sleeping" do
    config.virustotal_api_key = "fixture"
    config.cache_store = :memory
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    now = 1
    allow(client).to(receive(:monotonic) { now })
    request = stub_request(:get, %r{/domains/}).to_return(status: 429, headers: { "Retry-After" => "90" })
      .then.to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"harmless":1}}}}')
    expect(client.analyze_domain("example.org")[:error_type]).to(eq("RateLimitError"))
    now = 90
    expect(client.analyze_domain("example.org")[:error_type]).to(eq("ProviderUnavailable"))
    now = 91
    expect(client.analyze_domain("example.org")[:reputation_score]).to(eq(100))
    expect(request).to(have_been_requested.twice)
  ensure
    client&.close
  end
end

RSpec.describe("Recovery probe") do
  it "does not start a second request while a recovering provider is being checked" do
    client = ThreatIntelligence::Clients::BaseAPI.new(provider: :fixture)
    client.instance_variable_get(:@unavailable_until).set(1)
    allow(client).to receive(:monotonic).and_return(2)
    uri = URI("https://example.test/")
    allow(client).to receive(:exchange) do
      expect { client.send(:request_json, uri) }.to raise_error(ThreatIntelligence::Clients::ProviderUnavailable)
      [200, nil, "{}"]
    end
    expect(client.send(:request_json, uri)).to eq({})
    expect(client.instance_variable_get(:@unavailable_until).get).to eq(0)
  ensure
    client&.close
  end
end
