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

RSpec.describe("Calibration by indicator type") do
  it "keeps sparse cohorts separate and leaves raw scores unchanged" do
    config = ThreatIntelligence::Config.new
    config.calibration = ThreatIntelligence::Calibration.new([[100, false]], minimum: 1)
    config.calibration_by_type[:ip] = ThreatIntelligence::Calibration.new([[100, true]], minimum: 1)
    config.calibration_by_type[:domain] = ThreatIntelligence::Calibration.new([])
    engine = ThreatIntelligence::ScoringEngine.new(config.validate!)
    data = { example: { reputation_score: 80 } }
    expect(engine.evaluate_for(:ip, data)).to include(overall_score: 80, calibration: { accuracy: 100, samples: 1 })
    expect(engine.evaluate_for(:domain, data)[:calibration]).to be_nil
    expect(engine.evaluate_for(:url, data)[:calibration][:accuracy]).to eq(0)
    config.calibration_by_type[:bad] = nil
    expect { config.validate! }.to raise_error(ArgumentError)
  end
end
