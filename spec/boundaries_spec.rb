# frozen_string_literal: true

require "tmpdir"

RSpec.describe("Input boundary properties") do
  let(:config) { ThreatIntelligence::Config.new }

  it "rejects invalid global and provider settings before constructing a client" do
    invalid = { storage: :unknown, evidence_half_life: 0, provider_queue_size: -1, local_feeds: [nil],
                provider_concurrency: 33, cache_capacity: 0, retries: 6, share_query: 1, thresholds: [90, 70, 1],
                log_level: 99, provider_options: [], brands: [""], redis_url: "bad uri" }
    invalid.each do |key, value|
      copy = config.dup
      copy.public_send("#{key}=", value)
      expect { copy.validate! }.to(raise_error(ArgumentError))
    end
    config.storage = :sqlite
    expect { config.validate! }.to(raise_error(ArgumentError))
    config.storage = :memory
    config.redis_url = nil
    config.distributed = true
    expect { config.validate! }.to(raise_error(ArgumentError))
    config.distributed = false
    [nil, { limit: "10" }, { weight: 0 }, { enabled: 1 }, { share_path: nil }, { cache_ttl: -1 }].each do |options|
      config.provider_options = { sample: options }
      expect { config.validate! }.to(raise_error(ArgumentError))
    end
  end

  it "loads enabled environment providers and validates the endpoint" do
    allow(ENV).to(receive(:[]).and_call_original)
    allow(ENV).to(receive(:[]).with("MISP_API_KEY").and_return("fixture"))
    allow(ENV).to(receive(:[]).with("MISP_ENDPOINT").and_return("https://misp.example.test"))
    expect(config.validate!.enabled?(:misp)).to(be(true))
  end

  it "rejects unsupported documents and malformed rows without revealing data" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "feed.json")
      sample = { type: "domain", value: "example.test" }
      invalid = [{}, [nil], [{ value: 20 }], [sample.merge(source: "bad input")],
                 [sample.merge(reputation_score: 101)], [sample.merge(expires_at: 1)]]
      %w[hash url asn domain ip].each { |type| invalid << [{ type: type, value: "invalid" }] }
      invalid.each do |payload|
        File.write(file, JSON.generate(payload))
        expect { ThreatIntelligence::LocalFeed.new([file]) }.to(raise_error(ArgumentError, /Invalid local feed/))
      end
      expect { ThreatIntelligence::LocalFeed.new(["unknown.txt"]) }.to(raise_error(ArgumentError))
    end
  end

  it "validates job hosts, policies, malformed IDNs and urls" do
    target = ThreatIntelligence::Target
    ["", "invalid", "a@b"].each { |value| expect { target.job_host(value) }.to(raise_error(ArgumentError)) }
    expect { target.network("::ffff:192.0.2.1/80") }.to(raise_error(ArgumentError))
    expect { ThreatIntelligence::HostList.new(["invalid host"]) }.to(raise_error(ArgumentError))
    expect(target.url("https://name:ü@example.org/")).to(be_nil)
    expect(target.url("https://example.org/\n")).to(be_nil)
    classifier = ThreatIntelligence::URLClassifier.new
    expect(classifier.classify("invalid")[:classification]).to(eq("invalid"))
    signals = classifier.classify("https://a.b.c.d.abcdefghijklmnop1234.tk:1234/")[:indicators]
    expect(signals).to(include("High entropy label", "Suspicious TLD", "Multiple subdomains", "Non-standard port"))
  end

  it "rejects malformed extensions and normalizes isolated adapter errors" do
    registry = ThreatIntelligence::Registry.new
    expect { registry.register(:bad, types: [], client: Object.new) }.to(raise_error(ArgumentError))
    expect { ThreatIntelligence::Provider.new.register(registry) }.to(raise_error(ArgumentError))
    expect { ThreatIntelligence::Provider.new.lookup(:hash, "") }.to(raise_error(ArgumentError))
    client = double(lookup: [])
    registry.register(:a, types: [:ip], client: client)
    expect { registry.register(:a, types: [], client: client) }.to(raise_error(ArgumentError))
    expect(registry.query(:ip, "::1")[:a][:error_type]).to(eq("InvalidResponseError"))
    expect(registry.lookup(:a, :domain, "example.org")).to(have_key(:error))
    allow(client).to(receive(:lookup).and_raise(Timeout::Error))
    expect(registry.query(:ip, "::1")[:a][:error_type]).to(eq("ProviderTimeout"))
    expect(ThreatIntelligence::Evidence.sanitize({ deep: 30.times.reduce(0) { |x| [x] } }, 512)).to(have_key(:error))
    expect(ThreatIntelligence::Evidence.sanitize({ confidence: 0.5, value: nil }, 512)).not_to(have_key(:error))
  end
end

RSpec.describe("CLI failure and input contracts") do
  it "rejects malformed settings, unsupported actions and invalid options" do
    [%w[config bad], %w[config init a b], %w[feeds bad], %w[feeds validate], %w[benchmark --iterations 0],
     %w[providers bad], %w[check --config], %w[check], %w[check host --file input], %w[no-command],
     %w[check ::1 --output wrong.unknown]].each do |args|
      expect do
        expect { ThreatIntelligence::CLI.run(args) }.to(raise_error(SystemExit) { |e| expect(e.status).to(eq(1)) })
      end.to(output(/./).to_stderr)
    end
  end

  it "reads plain text files with progress and provides feed counts" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "input.txt")
      File.write(file, "::1\n" * 101)
      args = ["bulk", "--offline", "--file", file, "--progress", "--output", File.join(dir, "rows.jsonl")]
      expect { ThreatIntelligence::CLI.run(args) }.to(output(/Processed 100/).to_stderr)
      feed = File.join(dir, "test.csv")
      File.write(feed, "type,value\nip,::1\n")
      %w[validate stats].each do |command|
        expect { ThreatIntelligence::CLI.run(["feeds", command, feed]) }.to(output(/records_by_type/).to_stdout)
      end
      expect { ThreatIntelligence::CLI.run(["version"]) }.to(output(/\d+/).to_stdout)
    end
  end
end
