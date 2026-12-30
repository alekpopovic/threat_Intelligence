# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::ProviderHealth) do
  let(:config) do
    c = ThreatIntelligence::Config.new
    c.virustotal_api_key = c.abuseipdb_api_key = "fixture"
    c.provider_options = { otx: { enabled: true, key: "fixture" } }
    c
  end
  let(:probe) { described_class.new(config) }

  it "checks one provider without caching and hides sensitive values" do
    request = stub_request(:get, %r{/files/}).to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"harmless":1}}}}')
    2.times do
      result = probe.check(:virustotal, :hash, "a" * 64)
      expect(result).to include(success: true, evidence_status: "scored")
      expect(result.to_json).not_to match(/fixture|aaaaaa/)
    end
    expect(request).to have_been_requested.twice
    stub_request(:get, %r{/check}).to_return(body: '{"data":{"abuseConfidenceScore":2}}')
    expect(probe.check(:abuseipdb, :ip, "8.8.8.8")[:success]).to be(true)
    stub_request(:get, %r{/general}).to_return(body: '{"pulse_info":{"count":1}}')
    expect(probe.check(:otx, :domain, "example.org")[:evidence_status]).to eq("contextual")
  end

  it "rejects invalid, private and disallowed probes before transport" do
    config.blocklist = ["blocked.org"]
    [[:ip, "::1"], [:ip, "bad"], [:domain, "blocked.org"], [:url, "https://example.org/?x=1"], [:hash, "bad"]].each do |type, value|
      expect { probe.check(:virustotal, type, value) }.to raise_error(ArgumentError)
    end
    expect { probe.check(:abuseipdb, :domain, "example.org") }.to raise_error(ArgumentError)
    config.offline = true
    expect { described_class.new(config).check(:virustotal, :domain, "example.org") }.to raise_error(ArgumentError)
  end

  it "reports authentication failure and returns CLI exit 2" do
    allow(ThreatIntelligence).to receive(:config).and_return(config)
    allow(ENV).to receive(:[]).and_call_original
    { "TI_PROVIDER" => "virustotal", "TI_TYPE" => "url", "TI_APPROVED_INDICATOR" => "https://example.org/" }.each do |key, value|
      allow(ENV).to receive(:[]).with(key).and_return(value)
    end
    stub_request(:get, %r{/urls/}).to_return(status: 403)
    expect do
      expect { ThreatIntelligence::CLI.run(["providers", "health", "--live"]) }.to raise_error(SystemExit) { |e| expect(e.status).to eq(2) }
    end.to output(/"success":false/).to_stdout
  end
end
