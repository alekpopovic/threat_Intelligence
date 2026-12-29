# frozen_string_literal: true

RSpec.describe("Privacy") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:service) { ThreatIntelligence::Service.new(config: config) }

  it "keeps internal domains and offline targets local" do
    expect(Resolv::DNS).not_to(receive(:new))
    expect(service.analyze("host.internal")[:is_private]).to(be(true))
    config.offline = true
    expect(service.analyze("example.org")[:reputation][:risk_level]).to(eq("unknown"))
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
    result = service.analyze("#{target}#fragment")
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
