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

RSpec.describe("Heuristic explanations") do
  it "distinguishes articles from brand imitations" do
    config = ThreatIntelligence::Config.new
    config.brands = ["Beacon"]
    classifier = ThreatIntelligence::URLClassifier.new(config: config)
    %w[beacon-support beaocn login-beacon].each do |label|
      result = classifier.classify("https://#{label}.example")
      expect(result[:classification]).to(eq("suspicious"))
      expect(result[:signal_weights].values.sum).to(eq(result[:risk_score]))
    end
    expect(classifier.classify("https://beacon.example/docs/virus")[:risk_score]).to(eq(10))
    expect(classifier.classify("https://virus.example/docs/virus")[:risk_score]).to(eq(25))
  end
end

RSpec.describe("Context signals") do
  it "distinguishes same-host redirects and decodes keyword paths" do
    classifier = ThreatIntelligence::URLClassifier.new
    expect(classifier.classify("https://example.org/?next=https://example.org/index")[:indicators]).to(be_empty)
    expect(classifier.classify("https://example.org/%76irus")[:risk_score]).to(eq(25))
    expect(classifier.classify("https://example.org/help/virus")[:risk_score]).to(eq(10))
  end
end

RSpec.describe("IDN labels") do
  it "checks combinations inside each label without combining unrelated scripts" do
    classifier = ThreatIntelligence::URLClassifier.new
    expect(classifier.classify("https://pаy.example.test")[:indicators]).to include("Mixed scripts")
    expect(classifier.classify("https://тест.example.test")[:indicators]).not_to include("Mixed scripts")
  end
end

RSpec.describe("Training paths") do
  it "limits the discount to a whole leading section and preserves independent warnings" do
    client = ThreatIntelligence::URLClassifier.new
    expect(client.classify("https://example.test/training/virus")[:risk_score]).to eq(10)
    expect(client.classify("https://example.test/training-site/virus")[:risk_score]).to eq(25)
    expect(client.classify("https://192.0.2.1/training/virus")[:classification]).to eq("suspicious")
  end
end

RSpec.describe("Localized learning pages") do
  it "recognizes locales without suppressing executable downloads or login prompts" do
    client = ThreatIntelligence::URLClassifier.new
    expect(client.classify("https://example.test/sr-RS/lessons/phishing")[:risk_score]).to eq(10)
    %w[docs/phishing/login docs/virus.exe docs/%2e%2e/virus].each do |path|
      expect(client.classify("https://example.test/#{path}")[:risk_score]).to eq(25)
    end
  end
end

RSpec.describe("International signals") do
  it "scores Unicode and ASCII representations consistently" do
    client = ThreatIntelligence::URLClassifier.new
    host = "примерсрбија.test"
    raw = client.classify("https://#{host}/")
    expect(raw[:indicators]).not_to include("High entropy label")
    expect(client.classify("https://#{ThreatIntelligence::Target.normalize(host)}/")[:risk_score]).to eq(raw[:risk_score])
    expect(client.classify("https://example.test/ｖｉｒｕｓ")[:risk_score]).to eq(25)
  end
end

RSpec.describe("Combined URL signals") do
  let(:classifier) { ThreatIntelligence::URLClassifier.new }

  it "warns about cleartext account actions and disguised host boundaries" do
    %w[http://example.test/%6Cogin http://webmail.example.test/ https://bank.com.other.test/
       https://verify-account.test/ https://item12345.test/login].each do |url|
      expect(classifier.classify(url)[:classification]).to eq("suspicious"), url
    end
  end

  it "avoids ordinary login pages, search terms, articles and public suffixes" do
    %w[https://example.org/login http://example.org/training/login-guide http://example.org/?q=login
       https://www.example.co.uk/ https://item12345.test/ https://example.com/].each do |url|
      expect(classifier.classify(url)[:classification]).to eq("no_strong_indicators"), url
    end
  end
end
