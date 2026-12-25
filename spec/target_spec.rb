# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Service) do
  subject(:service) { described_class.new }

  it "rejects malformed inputs before network access" do
    ["http://", "https://user:pass@example.org", "999.0.0.1", "a.com\nb.com", "10.0.0.1/8"].each do |value|
      expect(service.analyze(value)).to(have_key(:error))
    end
  end

  it "skips providers for local addresses and IPv6 URLs" do
    expect(service.analyze("10.0.0.1")).to(include(is_private: true))
    expect(service.analyze("https://[::1]/")).to(include(virustotal: {}, domain_reputation: nil))
    expect(service.analyze("::ffff:127.0.0.1")).to(include(is_private: true))
  end

  it "does not label a substring or query parameter as malware" do
    classifier = ThreatIntelligence::URLClassifier.new
    expect(classifier.classify("https://example.org/blog/antivirus?ref=bit.ly")[:risk_score]).to(eq(0))
    expect(classifier.classify("https://bit.ly/path")[:classification]).to(eq("suspicious"))
  end
end

RSpec.describe("Bulk processing") do
  it "retains input order and errors" do
    results = ThreatIntelligence::Service.new.bulk_analyze(["invalid", "::1"])
    expect(results.first).to(have_key(:error))
    expect(results.last[:ip]).to(eq("::1"))
  end
end
