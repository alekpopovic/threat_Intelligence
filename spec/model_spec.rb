# frozen_string_literal: true

require_relative "../benchmark/temporal"

RSpec.describe(ThreatIntelligence::SignalModel) do
  it "adds warnings for trained signals without storing URLs or replacing existing warnings" do
    config = ThreatIntelligence::Config.new
    samples = [[["Long URL"], true], [[], false]] * 40
    config.signal_model = described_class.new(samples, version: "fixture")
    classifier = ThreatIntelligence::URLClassifier.new(config: config)
    expect(classifier.classify("https://example.org/#{"a" * 120}")[:indicators]).to include("Local signal model")
    expect(classifier.classify("https://example.org/")[:risk_score]).to eq(0)
    expect(classifier.classify("https://example.org/virus")[:risk_score]).to eq(25)
    expect { described_class.new([], version: "bad") }.to raise_error(ArgumentError)
  end

  it "excludes siblings of training domains from future evaluation" do
    Tempfile.create do |file|
      file.write("date,URL,label\n2025-01-01,http://a.org/login,0\n2025-01-01,https://b.org/,1\n2026-01-01,http://z.a.org/,1\n2026-01-01,http://c.org/login,0\n2026-01-01,https://d.org/,1\n")
      file.flush
      expect(Temporal.evaluate(file.path, Date.new(2026), minimum: 1)).to include(training: 2, test: 2)
    end
  end
end
