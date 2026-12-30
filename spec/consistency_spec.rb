# frozen_string_literal: true

require "tmpdir"

RSpec.describe("Observation consistency") do
  let(:config) { ThreatIntelligence::Config.new.tap { |c| c.offline = true } }

  it "compares scoring profiles using the same indicator type" do
    config.scoring_version = "2.0"
    config.provider_options = { a: { reliability_by_type: { ip: 0.5 } }, b: { reliability: 1.0 } }
    scores = { a: { reputation_score: 30 }, b: { reputation_score: 60 } }
    engine = ThreatIntelligence::ScoringEngine.new(config)
    expect(engine.compare(scores, type: :ip)[:balanced]).to eq(engine.evaluate_for(:ip, scores))
  end

  it "does not compare scores across weight changes or persist credentials" do
    history = config.history = ThreatIntelligence::History.new(":memory:", key: "k" * 32)
    config.allowlist = ["example.org"]
    [1, 4].each do |weight|
      config.provider_options = { a: { weight: weight, key: "PRIVATE" } }
      ThreatIntelligence.analyze("example.org", config: config)
    end
    expect(history.trend("example.org")[:reputation_delta]).to be_nil
    expect(history.entries("example.org").to_s).not_to include("PRIVATE")
  ensure
    history&.close
  end

  it "keeps API boot read-only even when the owner config has import paths" do
    Dir.mktmpdir do |dir|
      config.storage = :sqlite
      config.database_path = File.join(dir, "feed.db")
      ThreatIntelligence::SQLiteFeed.new(config.database_path, []).close
      config.local_feeds = [File.join(dir, "missing.csv")]
      ThreatIntelligence::API.new(token: "a" * 40, config: config).close
      expect(config.storage).to eq(:sqlite)
    end
  end

  it "keeps replay keys stable while distinguishing repeated observations" do
    url = "https://collector.example.org/"
    sink = ThreatIntelligence::Delivery.new(endpoint: url, format: :elastic, token: "example")
    rows = Array.new(2) { ThreatIntelligence.analyze("example.org", config: config) }
    rows += [1, 2].map { |day| { domain: "example.org", timestamp: "2026-01-0#{day}T00:00:00Z" } }
    seen = []
    stub_request(:post, url).to_return do |req|
      ids = req.body.lines.each_slice(2).map { |pair| JSON.parse(pair.first).dig("index", "_id") }
      seen << [req.headers.fetch("Idempotency-Key"), ids]
      { body: '{"errors":false}' }
    end
    allow(Time).to receive(:now).and_return(Time.utc(2026))
    sink.deliver(rows)
    allow(Time).to receive(:now).and_return(Time.utc(2027))
    sink.deliver(rows)
    expect(seen.first).to eq(seen.last)
    expect(seen.first.last.uniq.size).to eq(4)
  ensure
    sink&.close
  end
end

RSpec.describe("Adapter failure isolation") do
  it "withholds data that a provider cannot serialize" do
    response = { reputation_score: 20 }
    def response.to_json(*)
      raise "private"
    end
    expect(ThreatIntelligence::Evidence.sanitize(response, 1024)).to include(error_type: "InvalidResponseError")
  end

  it "honors the wait returned by a distributed quota store" do
    redis = double("redis")
    allow(Redis).to receive(:new).and_return(redis)
    allow(redis).to receive(:eval).and_return(125, 0)
    limiter = ThreatIntelligence::DistributedLimiter.new("redis://localhost", :example, 1)
    expect(limiter).to receive(:sleep).with(0.125)
    limiter.wait_if_needed
  end
end
