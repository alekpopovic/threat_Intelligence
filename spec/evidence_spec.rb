# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Evidence) do
  it "isolates invalid evidence from JSON streams" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = nil
    config.max_response_bytes = 128
    [Float::NAN, Float::INFINITY, "\xFF", Object.new, "x" * 130, { k: 1, "k" => 2 }].each do |bad|
      client = double(lookup: { reputation_score: 100, other: bad })
      registry = ThreatIntelligence::Registry.new.register(:test, types: [:hash], client: client)
      result = ThreatIntelligence.analyze("a" * 32, config: config, registry: registry)
      expect(result[:status]).to(eq("failed"))
      expect(result.to_json).to(include("InvalidResponseError"))
    end
  end
end

RSpec.describe("Evidence normalization") do
  it "converts abuse confidence and strips expired scores" do
    evidence = ThreatIntelligence::Evidence.new(:abuseipdb, { abuse_confidence_score: 80 })
    expect(evidence.score).to(eq(20))
    old = ThreatIntelligence::Evidence.new(:other, { last_analysis_date: 1, reputation_score: 80 }, now: 50, max_age: 40)
    expect([old.age, old.status, old.score]).to(eq([49, "expired", nil]))
  end
end

RSpec.describe("Abuse confidence conversion") do
  it "inverts integer abuse confidence into reputation" do
    expect(ThreatIntelligence::Evidence.new(:abuseipdb, { abuse_confidence_score: 75 }).score).to eq(25)
  end
end

RSpec.describe("Evidence data boundaries") do
  it "keeps ordinary floats and rejects deeply nested arrays below the JSON parser limit" do
    expect(ThreatIntelligence::Evidence.sanitize({ x: 1.5 }, 300)).to eq(x: 1.5)
    nested = 26.times.reduce(0) { |value, _| [value] }
    expect(ThreatIntelligence::Evidence.sanitize({ x: nested }, 300)).to include(error_type: "InvalidResponseError")
  end
end
