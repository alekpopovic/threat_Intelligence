# frozen_string_literal: true

RSpec.describe("Privacy") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:service) { ThreatIntelligence::Service.new(config: config) }

  it "keeps internal domains and offline targets local" do
    expect(Resolv::DNS).not_to(receive(:new))
    expect(service.analyze("host.internal")[:is_private]).to(be(true))
    service.close
    config.offline = true
    expect(ThreatIntelligence.analyze("example.org", config: config)[:reputation][:risk_level]).to(eq("unknown"))
  end

  it "removes fragments and query values from all results" do
    data = service.analyze("http://localhost.local/path?token=SECRET#SECRET")
    expect(data.to_json).not_to(include("SECRET"))
    expect(service.analyze("https://user:secret@example.org")).to(have_key(:error))
  end

  it "rejects bad limits and hides credentials" do
    config.redis_url = "redis://:secret@localhost"
    expect(config.inspect).not_to(include("secret"))
    config.timeout = 0
    expect { service }.to(raise_error(ArgumentError))
  end
end

RSpec.describe("Configuration boundaries") do
  let(:config) { ThreatIntelligence::Config.new }

  it "rejects unsafe endpoints and invalid settings before requests" do
    [{ redis_url: "http://localhost" }, { signal_weights: { a: -1 } },
     { provider_options: { misp: { enabled: true, endpoint: "http://example.org" } } },
     { internal_suffixes: nil }, { observer: 1 }, { cache_store: :unknown },
     { virustotal_api_key: "broken\nheader" }].each do |pair|
      copy = config.dup
      pair.each { |name, value| copy.public_send("#{name}=", value) }
      expect { copy.validate! }.to(raise_error(ArgumentError))
    end
  end

  it "checks URL length and normalizes mapped addresses before policy checks" do
    config.max_input_bytes = 64
    config.blocklist = ["8.8.8.8"]
    service = ThreatIntelligence::Service.new(config: config)
    expect(service.analyze_url("https://example.org/#{"A" * 64}")).to(have_key(:error))
    expect(service.analyze_url("https://[::ffff:8.8.8.8]/")).to(be_malicious)
    expect(service.analyze("100.64.0.1")[:is_private]).to(be(true))
  end

  it "isolates user-provided configuration from global settings" do
    config.offline = true
    config.brands = ["example"]
    expect(ThreatIntelligence.analyze("examp1e.org", config: config)).to(be_suspicious)
  end
end

RSpec.describe("Provider privacy") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:service) { ThreatIntelligence::Service.new(config: config) }

  before do
    config.virustotal_api_key = "fixture"
    config.cache_store = :memory
  end

  it "isolates invalid UTF-8 within bulk requests" do
    expect(service.bulk_analyze(["\xFF", "::1"]).map { |r| r[:status] }).to(eq(["failed", "unknown"]))
  end

  it "requires explicit consent before sending a URL query and never sends the fragment" do
    target = "https://8.8.8.8/login?token=test"
    expect(service.analyze(target).providers).to(be_empty)
    config.share_query = true
    id = Base64.urlsafe_encode64(target, padding: false)
    stub_request(:get, "https://www.virustotal.com/api/v3/urls/#{id}").to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"undetected":1}}}}')
    expect(service.analyze(target).providers).to(be_empty)
    service.close
    result = ThreatIntelligence.analyze("#{target}#fragment", config: config)
    expect(result.providers).to(have_key(:virustotal))
    expect(result.to_json).not_to(include("token=test"))
  end

  it "does not contact configured feeds during local evaluation" do
    config.offline = true
    config.provider_options[:urlhaus] = { enabled: true, key: "fixture" }
    expect(service.analyze("https://example.org").providers).to(be_empty)
    service.close
  end
end

RSpec.describe("Private output channels") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:url) { "https://example.org/PATHSECRET?q=QUERYSECRET#FRAGSECRET" }

  it "keeps synthetic secrets out of all formats and forbids offline I/O" do
    config.offline = config.redact_paths = config.distributed = true
    config.redis_url = "redis://localhost"
    config.virustotal_api_key = "fixture"
    expect(Redis).not_to(receive(:new))
    expect(Resolv::DNS).not_to(receive(:new))
    expect(Net::HTTP).not_to(receive(:new))
    service = ThreatIntelligence::Service.new(config: config)
    rows = service.bulk_analyze([url, "SENDERSECRET@example.org"])
    expect(rows.to_json).not_to(include("SECRET"))
    ThreatIntelligence::ReportGenerator::FORMATS.each do |format|
      expect(ThreatIntelligence::ReportGenerator.new.generate(rows, format: format)).not_to(include("SECRET"))
    end
  ensure
    service&.close
  end

  it "allows only the public domain lookup and sanitizes telemetry" do
    events = []
    config.observer = ->(event) { events << event }
    config.virustotal_api_key = "fixture"
    config.cache_store = :memory
    config.provider_options = {}
    config.share_path = false
    resolver = double(getaddresses: [], getresources: [], close: nil)
    allow(resolver).to(receive(:timeouts=))
    allow(Resolv::DNS).to(receive(:new).and_return(resolver))
    stub = stub_request(:get, "https://www.virustotal.com/api/v3/domains/example.org")
      .to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"harmless":1}}}}')
    [url, url.split("?").first].each do |target|
      result = ThreatIntelligence.analyze(target, config: config)
      expect(result.providers).to(be_empty)
      expect(result[:domain_reputation].risk_level).to(eq("low"))
    end
    expect(stub).to(have_been_requested.twice)
    expect(events.to_json).not_to(include("SECRET"))
  end

  it "sanitizes CLI output and diagnostics" do
    expect do
      ThreatIntelligence::CLI.run(["check", url, "--offline", "--redact-paths", "--verbose"])
    end.to(output(/\A(?!.*SECRET).*example.org/m).to_stdout.and(output(/\A(?!.*SECRET).*unknown/m).to_stderr))
  end

  it "prepares only validated host names for job queues" do
    [url, "SENDERSECRET@example.org"].each do |value|
      expect(ThreatIntelligence::Target.job_host(value)).to(eq("example.org"))
    end
    expect { ThreatIntelligence::Target.job_host("https://name:secret@example.org") }.to(raise_error(ArgumentError))
  end
end

RSpec.describe(ThreatIntelligence::Privacy) do
  it "isolates copies and permits only stricter per-source settings" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "fixture"
    config.provider_options = { virustotal: { share_path: false } }
    config.privacy { |p| p.redact_paths = true }
    copy = config.dup
    copy.redact_paths = false
    expect(config.redact_paths).to(be(true))
    row = ThreatIntelligence.analyze("https://8.8.8.8/PRIVATE", config: config)
    expect(row.providers.dig(:virustotal, :status)).to(eq("skipped"))
    expect(row.to_json).not_to(include("PRIVATE"))
    expect(config.privacy.permits_url?(URI("https://example.test/?q=1"), share_query: true)).to(be(false))
  end
end

RSpec.describe("Report privacy matrix") do
  it "omits sensitive fields and rejected inputs across exports and streaming" do
    config = ThreatIntelligence::Config.new
    config.offline = config.redact_paths = true
    config.virustotal_api_key = "SECRET_KEY"
    config.provider_options = { custom: { key: "SECRET_OTHER" } }
    targets = ["https://example.test/SECRET_PATH?SECRET_QUERY#SECRET_FRAGMENT", "SECRET_SENDER@example.test",
               "https://SECRET_USER@example.test", "SECRET_INPUT", "192.0.2.2"]
    rows = ThreatIntelligence.with_service(config: config) { |service| service.bulk_analyze(targets) }
    generator = ThreatIntelligence::ReportGenerator.new
    ThreatIntelligence::ReportGenerator::FORMATS.each do |format|
      [rows, *rows].each do |data|
        expect(generator.generate(data, format: format)).not_to include("SECRET")
      end
    end
    %w[json csv jsonl].each do |format|
      stream = StringIO.new
      generator.stream(rows, stream, format: format)
      expect(stream.string).not_to include("SECRET")
    end
  end
end

RSpec.describe("Confidential settings") do
  it "exports only non-sensitive diagnostics and isolates copied provider settings" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "SECRET_TOKEN"
    config.redis_url = "redis://:SECRET_PASSWORD@localhost"
    config.provider_options[:custom] = { key: "SECRET_KEY", endpoint: "https://SECRET_URL" }
    config.local_feeds = ["SECRET_PATH"]
    config.dup.provider_options[:custom][:key] = "changed"
    expect(config.provider_options[:custom][:key]).to eq("SECRET_KEY")
    expect(JSON.parse(config.to_json)["redis_configured"]).to be(true)
    expect(YAML.safe_load(YAML.dump(config))["storage"]).to eq("memory")
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    [YAML.dump(config), config.to_json, config.inspect, client.inspect].each { |text| expect(text).not_to include("SECRET") }
  ensure
    client&.close
  end
end

RSpec.describe("Audit log") do
  it "writes exactly one line per analysis with no targets, explanations or credentials" do
    io = StringIO.new
    config = ThreatIntelligence::Config.new
    config.offline = true
    config.audit_log = ThreatIntelligence::AuditLog.new(io)
    ThreatIntelligence.with_service(config: config) do |service|
      service.bulk_analyze(["https://secret.test/SECRET", "SECRET@secret.test", "SECRET"])
    end
    events = io.string.lines.map { |line| JSON.parse(line) }
    expect(events.size).to eq(3)
    expect(events.map { |e| e["status"] }).to include("failed")
    expect(io.string.downcase).not_to include("secret")
  end
end
