# frozen_string_literal: true

RSpec.describe("Provider parallelism") do
  it "runs independent adapters together with deterministic output order" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = nil
    config.provider_concurrency = 2
    config.analysis_timeout = 2
    registry = ThreatIntelligence::Registry.new
    gate = Concurrent::CountDownLatch.new(2)
    [:left, :right].each do |name|
      client = double
      allow(client).to(receive(:lookup) do
        gate.count_down
        raise "No concurrency" unless gate.wait(1)

        { reputation_score: 75 }
      end)
      registry.register(name, types: [:hash], client: client)
    end
    row = ThreatIntelligence.analyze("a" * 32, config: config, registry: registry)
    expect(row.providers.keys).to(eq([:virustotal, :left, :right]))
    expect(row[:reputation][:providers_available]).to(eq(2))
  end
end
