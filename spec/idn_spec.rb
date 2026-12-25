# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::URLClassifier) do
  let(:config) { ThreatIntelligence::Config.new }
  let(:classifier) { described_class.new(config: config) }

  it "normalizes Unicode and uses the public suffix list" do
    result = classifier.classify("https://www.bücher.co.uk/")
    expect(result[:registered_domain]).to(eq("xn--bcher-kva.co.uk"))
    expect(classifier.classify("https://example.org/search?q=phishing")[:risk_score]).to(eq(0))
  end

  it "flags near matches, mixed scripts and redirect parameters" do
    config.brands = ["example"]
    expect(classifier.classify("https://exаmple.org")[:indicators]).to(include("Mixed scripts"))
    expect(classifier.classify("https://examp1e.org")[:classification]).to(eq("suspicious"))
    expect(classifier.classify("https://example.org/?next=https://other.org")[:risk_score]).to(eq(15))
  end

  it "applies local policy before network queries" do
    config.blocklist = ["example.org"]
    config.allowlist = ["example.net"]
    service = ThreatIntelligence::Service.new(config: config)
    expect(service.analyze("https://example.org")).to(be_malicious)
    expect(service.analyze("EXAMPLE.NET.").risk_level).to(eq("low"))
  end
end
