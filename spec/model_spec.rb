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

RSpec.describe(ThreatIntelligence::ModelRegistry) do
  it "verifies each activation and retains the dataset identity without its URLs" do
    key = OpenSSL::PKey.generate_key("ED25519")
    Dir.mktmpdir do |dir|
      registry = described_class.new(dir, public_key: key.public_to_pem)
      model = ThreatIntelligence::SignalModel.new([[["Long URL"], true], [[], false]] * 30, version: "fixture-1")
      options = { signing_key: key, cutoff: "2025-01-01", dataset: "a" * 64 }
      digest = registry.publish(model, **options)
      expect(registry.current.probability(["Long URL"])).to eq(model.probability(["Long URL"]))
      expect(registry.metadata(digest)).to include("sample_counts" => [30, 30])
      registry.publish(model, **options.merge(cutoff: "2025-02-01"))
      expect(registry.activate(digest).version).to eq("fixture-1")
      expect { registry.activate("../other") }.to raise_error(ArgumentError)
      expect { registry.publish(model, **options.merge(dataset: "bad")) }.to raise_error(ArgumentError)
      wrong = described_class.new(dir, public_key: OpenSSL::PKey.generate_key("ED25519").public_to_pem)
      expect { wrong.publish(model, **options) }.to raise_error(ArgumentError)
      expect { wrong.current }.to raise_error(ArgumentError)
      path = File.join(dir, "#{digest}.json")
      File.write(path, File.read(path).sub("fixture-1", "fixture-2"))
      expect { registry.current }.to raise_error(ArgumentError)
      expect { ThreatIntelligence::SignalModel.restore("rates" => { "a" => [0.0, 1.0] }) }.to raise_error(ArgumentError)
    end
  end
end
