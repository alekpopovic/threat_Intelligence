# frozen_string_literal: true

require "tmpdir"

RSpec.describe("Public input contracts") do
  let(:config) { ThreatIntelligence::Config.new }

  it "rejects invalid collaborators, policy values and ambiguous service requests" do
    [:rules, :audit_log, :history, :calibration, :feed_checksums].each do |key|
      invalid = config.dup
      invalid.public_send("#{key}=", Object.new)
      expect { ThreatIntelligence.analyze("AS1", config: invalid) }.to raise_error(ArgumentError)
    end
    expect { ThreatIntelligence::Rules.new(nil) }.to raise_error(ArgumentError)
    expect { ThreatIntelligence::RateLimiter.new(0) }.to raise_error(ArgumentError)
    expect { ThreatIntelligence::Target.network("192.0.2.1") }.to raise_error(ArgumentError)
    expect(ThreatIntelligence::Target.job_host("::1")).to eq("::1")
    expect(ThreatIntelligence::NetworkIndex.new.matches(nil)).to be_empty
    expect(ThreatIntelligence::Evidence.new(:fixture, { abuse_confidence_score: 1.5 }).score).to eq(98.5)
    expect(ThreatIntelligence::Evidence.new(:fixture, { reputation_score: 101 }).status).to eq("failed")
    expect { Class.new(ThreatIntelligence::Provider) { supports :ip }.new.register(ThreatIntelligence::Registry.new) }.to raise_error(ArgumentError)
    metrics = ThreatIntelligence::Metrics.new
    metrics.call(event: "bad name", provider: :none)
    expect(metrics.prometheus).to be_empty
    config.offline = true
    ThreatIntelligence.with_service(config: config) do |service|
      expect { service.reload_local_feeds!([]) }.to raise_error(ArgumentError)
      expect { service.update_local_feeds! }.to raise_error(ArgumentError)
      expect(service.analyze("x@invalid")[:error]).to eq("Invalid sender domain")
      expect(service.analyze_url("AS1")[:status]).to eq("failed")
    end
  end

  it "accepts unix Redis and rejects MISP endpoints with credentials" do
    config.redis_url = "unix:///tmp/test.sock"
    expect(config.validate!).to eq(config)
    config.provider_options[:misp] = { enabled: true, endpoint: "https://user:pass@example.test/" }
    expect { config.validate! }.to raise_error(ArgumentError)
  end

  it "rejects malformed reports and distinguishes explicit allow decisions" do
    comparison = ThreatIntelligence::ReportComparison.new
    base = { "schema_version" => "1.0" }
    [false, [nil], [base], [base.merge("domain" => "one.test", "reputation" => "text")]].each do |rows|
      expect { comparison.compare(base.merge("results" => rows), base) }.to raise_error(ArgumentError)
    end
    row = base.merge("domain" => "example.test", "reputation" => { "explanation" => [nil] })
    report = base.merge("results" => [row])
    expect(comparison.compare(report, report)).to be_empty
    generator = ThreatIntelligence::ReportGenerator.new
    expect { generator.stream([], StringIO.new, format: :stix) }.to raise_error(ArgumentError)
    expect(generator.generate({ policy: "allow" })).to include("Allowed by local policy")
  end

  it "enforces signed and checkpointed import boundaries" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "input.jsonl")
      File.write(path, "\n" + ("{\"type\":\"asn\",\"value\":\"23\"}\n" * 129))
      if File.readable?("/proc/self/status")
        expect(ThreatIntelligence::FeedReader.new([path], memory_limit: 2**40).count).to eq(129)
      end
      allow(File).to receive(:readable?).and_call_original
      allow(File).to receive(:readable?).with("/proc/self/status").and_return(false)
      expect { ThreatIntelligence::FeedReader.new([path], memory_limit: 2**40).count }.to raise_error(ArgumentError)
      expect { ThreatIntelligence::FeedReader.new([]).parse([], 0) }.to raise_error(ArgumentError)
      key = OpenSSL::PKey.generate_key("ED25519")
      File.write("#{path}.sig", "")
      expect { ThreatIntelligence::SQLiteFeed.new(":memory:", [path], public_key: key.public_to_pem) }.to raise_error(ArgumentError)
      store = ThreatIntelligence::SQLiteFeed.new(":memory:", [], checksums: { path => Digest::SHA256.file(path).hexdigest })
      expect(store.resume_import([path])).to eq(129)
      expect(store.update(remove: [path], add: [path])).to eq(2)
      File.write(path, "{}")
      expect { store.resume_import([path]) }.to raise_error(ArgumentError)
      store.close
      history = ThreatIntelligence::History.new(":memory:", key: "k" * 32)
      2.times { history.close }
    end
  end

  it "rejects incomplete CLI input and handles non-streaming bulk output" do
    cli = ThreatIntelligence::CLI
    [%w[compare], %w[cache clear --yes], %w[feeds lookup AS1], %w[check invalid --offline]].each do |args|
      expect { cli.run(args) }.to raise_error(SystemExit)
    end
    expect { cli.run(%w[cache stats --json]) }.to output(/providers/).to_stdout
    expect { cli.run(%w[bulk ::1 --offline --format md]) }.to output(/Threat Intelligence/).to_stdout
    Dir.mktmpdir do |dir|
      file = File.join(dir, "empty.txt")
      File.write(file, "")
      %w[md jsonl].each do |format|
        expect { cli.run(["bulk", "--offline", "--format", format, "--file", file]) }.to raise_error(SystemExit)
      end
      File.write(file, "[]")
      expect { cli.run(["config", "--config", file]) }.to raise_error(SystemExit)
      File.write(file, "offline: true")
      expect { cli.run(["config", "--config", file]) }.to output(/providers/).to_stdout
    end
  end
end

RSpec.describe("Module configuration") do
  it "isolates global application defaults" do
    initial = ThreatIntelligence.config
    ThreatIntelligence.config = ThreatIntelligence::Config.new
    ThreatIntelligence.configure { |config| config.offline = true }
    expect(ThreatIntelligence.config.offline).to be(true)
  ensure
    ThreatIntelligence.config = initial
  end

  it "handles encoding and parser errors without including the original payload" do
    allow(Addressable::IDNA).to receive(:to_ascii).and_raise(ArgumentError, "bad input")
    expect(ThreatIntelligence::Target.normalize("é.example")).to eq("")
    allow(URI).to receive(:parse).and_raise(URI::InvalidURIError)
    expect(ThreatIntelligence::Target.url("https://example.test")).to be_nil
    expect(ThreatIntelligence::Evidence.sanitize({ payload: 999**1000 }, 4)).to include(error_type: "InvalidResponseError")
  end
end
