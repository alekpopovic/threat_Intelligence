# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Clients::VirusTotal) do
  subject(:client) { described_class.new }

  before do
    allow(ThreatIntelligence.config).to(receive(:virustotal_api_key).and_return("test"))
    allow(ThreatIntelligence.config).to(receive(:redis_url).and_return(nil))
  end

  { 429 => "RateLimitError", 403 => "AuthenticationError", 500 => "APIError", 200 => "APIError" }.each do |status, type|
    it "keeps the error type for HTTP #{status} and hides response bodies" do
      http = Net::HTTP.new("example.org")
      allow(Net::HTTP).to(receive(:new).and_return(http))
      allow(http).to(receive(:request).and_return(double(code: status.to_s, body: "secret")))
      result = client.analyze_domain("example.org")
      expect(result[:error_type]).to(eq(type))
      expect(result[:error]).not_to(include("secret"))
    end
  end

  it "reads cached fields using the same keys as a fresh response" do
    allow(ThreatIntelligence.config).to(receive(:redis_url).and_return("redis://localhost"))
    allow(Redis).to(receive(:new).and_return(double(get: '{"reputation_score":75}')))
    expect(client.analyze_ip("8.8.8.8")).to(eq(reputation_score: 75))
  end
end

RSpec.describe(ThreatIntelligence::RateLimiter) do
  it "preserves recent requests across a sliding window" do
    now = 0
    sleeper = double
    allow(sleeper).to(receive(:sleep) { |seconds| now += seconds })
    limiter = described_class.new(2, clock: -> { now }, sleeper: sleeper)
    limiter.wait_if_needed
    now = 15
    limiter.wait_if_needed
    limiter.wait_if_needed
    expect(now).to(eq(60))
    limiter.wait_if_needed
    expect(now).to(eq(75))
  end
end

RSpec.describe("Provider evidence") do
  before do
    allow(ThreatIntelligence.config).to(receive(:virustotal_api_key).and_return("test"))
    allow(ThreatIntelligence.config).to(receive(:abuseipdb_api_key).and_return("test"))
    allow(ThreatIntelligence.config).to(receive(:redis_url).and_return(nil))
  end

  it "excludes inconclusive scans from the reputation score" do
    client = ThreatIntelligence::Clients::VirusTotal.new
    stats = { "undetected" => 98, "malicious" => 1, "harmless" => 1 }
    payload = { "data" => { "attributes" => { "last_analysis_stats" => stats } } }
    allow(client).to(receive(:make_request).and_return(payload))
    expect(client.analyze_url("https://example.org")[:reputation_score]).to(eq(50))
    stats.delete("malicious")
    stats.delete("harmless")
    expect(client.analyze_domain("example.org")[:reputation_score]).to(be_nil)
  end

  it "rejects malformed counts and confidence outside the supported range" do
    vt = ThreatIntelligence::Clients::VirusTotal.new
    abuse = ThreatIntelligence::Clients::AbuseIPDB.new
    payload = { "data" => { "attributes" => { "last_analysis_stats" => { "harmless" => -1 } } } }
    allow(vt).to(receive(:make_request).and_return(payload))
    allow(abuse).to(receive(:make_request).and_return({ "data" => { "abuseConfidenceScore" => 101 } }))
    expect(vt.analyze_ip("8.8.8.8")).to(have_key(:error))
    expect(abuse.check_ip("8.8.8.8")).to(have_key(:error))
  end
end
