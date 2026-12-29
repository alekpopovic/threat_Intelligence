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
