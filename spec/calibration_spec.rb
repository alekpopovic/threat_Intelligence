# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Calibration) do
  it "preserves raw coverage and withholds unsupported or inconclusive estimates" do
    config = ThreatIntelligence::Config.new
    config.calibration = described_class.new([[90, true], [100, false]], minimum: 2)
    engine = ThreatIntelligence::ScoringEngine.new(config.validate!)
    expect(engine.evaluate(a: { reputation_score: 30 })).to include(confidence: 100, calibration: { accuracy: 50.0, samples: 2 })
    expect(engine.evaluate({})[:calibration]).to be_nil
    expect(config.calibration.estimate(89)).to be_nil
    expect { described_class.new([[101, false]]) }.to raise_error(ArgumentError)
    expect { described_class.new([[99, "false"]]) }.to raise_error(ArgumentError)
    expect { described_class.new([], minimum: 0) }.to raise_error(ArgumentError)
  end
end

RSpec.describe("Empirical accuracy") do
  it "uses correct predictions as the numerator in an asymmetric sample" do
    model = ThreatIntelligence::Calibration.new([[50, true], [50, true], [50, true], [50, false]], minimum: 4)
    expect(model.estimate(50)).to eq(accuracy: 75.0, samples: 4)
  end
end
