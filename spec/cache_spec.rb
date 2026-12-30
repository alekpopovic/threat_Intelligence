# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Cache) do
  let(:config) { ThreatIntelligence::Config.new }
  let(:cache) { described_class.new(config: config) }

  it "expires entries, isolates mutations and allows deletion" do
    config.cache_store = :memory
    allow(cache).to(receive(:now).and_return(0, 1, 2, 4))
    cache.set("key", { nested: [1] }, ttl: 3)
    cache.get("key")[:nested].clear
    expect(cache.get("key")[:nested]).to(eq([1]))
    expect(cache.get("key")).to(be_nil)
    cache.set("key", {})
    cache.delete("key")
    expect(cache.get("key")).to(be_nil)
  end

  it "rotates provider entries without resetting distributed quotas" do
    namespace = config.redis_namespace
    original = config.cache_prefix
    config.cache_generation = 3
    expect(config.snapshot.cache_prefix).not_to eq(original)
    expect(config.redis_namespace).to eq(namespace)
    config.cache_generation = -1
    expect { config.snapshot }.to raise_error(ArgumentError)
    config.cache_generation = 0
    config.postgres_pool_size = 0
    expect { config.snapshot }.to raise_error(ArgumentError)
  end

  it "supports disabled caches" do
    config.cache_store = :null
    cache.set("key", { ok: true })
    expect(cache.get("key")).to(be_nil)
  end

  it "deduplicates concurrent lookups" do
    config.virustotal_api_key = "test"
    config.cache_store = :memory
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    stub = stub_request(:get, %r{/ip_addresses/}).to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"undetected":1}}}}')
    threads = Array.new(8) { Thread.new { client.analyze_ip("8.8.8.8") } }
    threads.each(&:value)
    expect(stub).to(have_been_requested.once)
  end

  it "streams bounded batches while preserving order" do
    service = ThreatIntelligence::Service.new
    stream = service.each_result(["::1", "::1", "invalid"].lazy, max_concurrency: 2)
    expect(stream.map { |r| r[:ip] }).to(eq(["::1", "::1", nil]))
    expect { service.bulk_analyze([], max_concurrency: 0) }.to(raise_error(ArgumentError))
  end
end

RSpec.describe("Reusable sessions") do
  it "evicts the least recently accessed entry" do
    config = ThreatIntelligence::Config.new
    config.cache_capacity = 2
    config.cache_store = :memory
    cache = ThreatIntelligence::Cache.new(config: config)
    cache.set("a", 1)
    cache.set("b", 2)
    cache.get("a")
    cache.set("c", 3)
    expect(["a", "b", "c"].map { |k| cache.get(k) }).to(eq([1, nil, 3]))
  end

  it "reuses provider data and applies the configured expiry" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "fixture"
    config.provider_options = { virustotal: { cache_ttl: 17 } }
    store = double(delete: nil)
    config.cache_store = store
    allow(store).to(receive(:read).and_return(nil, { reputation_score: 100 }))
    expect(store).to(receive(:write).with(anything, anything, expires_in: 17).once)
    request = stub_request(:get, %r{/files/}).to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"harmless":1}}}}')
    ThreatIntelligence.with_service(config: config) { |s| 2.times { s.analyze("a" * 32) } }
    expect(request).to(have_been_requested.once)
  end
end

RSpec.describe("Negative cache policy") do
  it "does not reuse an explicit miss at zero TTL and preserves provider-mandated cache durations" do
    config = ThreatIntelligence::Config.new
    config.cache_store = :memory
    config.provider_options[:fixture] = { negative_cache_ttl: 0 }
    client = ThreatIntelligence::Clients::BaseAPI.new(config: config, provider: :fixture)
    client.send(:fetch_with_cache, "item") { { matched: false } }
    result = client.send(:fetch_with_cache, "item") { { matched: false, cache_duration: 30, fresh: true } }
    expect(result[:fresh]).to be(true)
    expect(client.send(:fetch_with_cache, "item") { raise "unexpected" }).to eq(result)
    config.provider_options[:fixture][:negative_cache_ttl] = -1
    expect { config.validate! }.to raise_error(ArgumentError)
  ensure
    client&.close
  end
end

RSpec.describe("Batch cache") do
  it "preserves missing keys in memory and handles Redis failures" do
    c = ThreatIntelligence::Config.new
    c.cache_store = :memory
    cache = ThreatIntelligence::Cache.new(config: c)
    cache.set_many({ "a" => { score: 40 } })
    expect(cache.get_many(%w[a b])).to eq([{ score: 40 }, nil])
    c.cache_store = nil
    c.redis_url = "redis://localhost"
    redis = double
    allow(Redis).to receive(:new).and_return(redis)
    cache = ThreatIntelligence::Cache.new(config: c)
    allow(redis).to receive(:mget).and_return(['{"score":40}', nil])
    expect(cache.get_many(%w[a b])).to eq([{ score: 40 }, nil])
    allow(redis).to receive(:pipelined).and_yield(redis)
    expect(redis).to receive(:setex).and_raise(IOError)
    cache.set_many({ "a" => {} })
    allow(redis).to receive(:mget).and_raise(IOError)
    expect(cache.get_many(%w[a])).to eq([nil])
  end
end
