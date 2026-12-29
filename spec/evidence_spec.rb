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
