# frozen_string_literal: true

require "tmpdir"

RSpec.describe(ThreatIntelligence::History) do
  it "persists only the latest summaries and never stores the original input or key" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "records.db")
      key = "hidden" * 8
      target = "https://private.test/token?PRIVATE"
      config = ThreatIntelligence::Config.new
      config.offline = true
      config.history = described_class.new(path, key: key, limit: 1)
      expect(config.history.inspect).not_to include(key)
      ThreatIntelligence.analyze(target, config: config)
      config.blocklist = ["private.test"]
      ThreatIntelligence.analyze(target, config: config)
      ThreatIntelligence.analyze("invalid", config: config)
      config.history.close
      history = described_class.new(path, key: key)
      expect(history.entries(target).map { |entry| entry[:verdict] }).to eq(["malicious"])
      expect(history.entries("invalid")).to be_empty
      history.close
      expect(File.binread(path)).not_to match(/PRIVATE|private.test|hidden/)
    end
    expect { described_class.new(":memory:", key: "short") }.to raise_error(ArgumentError)
  end
end

RSpec.describe("Retained reputation trend") do
  it "withholds deltas when a policy changes and counts transitions" do
    config = ThreatIntelligence::Config.new
    config.offline = true
    history = config.history = ThreatIntelligence::History.new(":memory:", key: "k" * 32)
    expect(history.trend("example.org")).to eq(samples: 0)
    config.allowlist = ["example.org"]
    ThreatIntelligence.analyze("example.org", config: config)
    expect(history.trend("example.org")[:reputation_delta]).to be_nil
    config.blocklist = ["example.org"]
    ThreatIntelligence.analyze("example.org", config: config)
    expect(history.trend("example.org")).to include(samples: 2, verdict_changes: 1, reputation_delta: nil)
    2.times { ThreatIntelligence.analyze("other.org", config: config) }
    expect(history.trend("other.org")[:reputation_delta]).to be_nil
    config.allowlist = ["ok.org"]
    2.times { ThreatIntelligence.analyze("ok.org", config: config) }
    expect(history.trend("ok.org")[:reputation_delta]).to eq(0)
  ensure
    history&.close
  end
end
