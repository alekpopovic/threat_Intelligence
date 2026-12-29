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

RSpec.describe("Parallel deadlines") do
  it "preserves the fast provider even when the first one times out" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = nil
    config.provider_concurrency = 2
    config.analysis_timeout = 0.2
    registry = ThreatIntelligence::Registry.new
    slow = double
    allow(slow).to(receive(:lookup) { sleep(2) })
    registry.register(:slow, types: [:hash], client: slow)
    registry.register(:fast, types: [:hash], client: double(lookup: { reputation_score: 90 }))
    row = ThreatIntelligence.analyze("a" * 32, config: config, registry: registry)
    expect(row.providers[:slow]).to(include(error_type: "DeadlineExceeded"))
    expect(row.risk_score).to(eq(10))
  end
end

RSpec.describe("Bounded provider work") do
  it "drains an undersized queue without discarding results" do
    config = ThreatIntelligence::Config.new
    config.provider_concurrency = 2
    config.provider_queue_size = 1
    config.virustotal_api_key = nil
    registry = ThreatIntelligence::Registry.new
    10.times do |i|
      client = double
      allow(client).to(receive(:lookup) {
                         sleep(0.003)
                         { reputation_score: 80 } })
      registry.register(:"p#{i}", types: [:hash], client: client)
    end
    row = ThreatIntelligence.analyze("a" * 32, config: config, registry: registry)
    expect(row.dig(:reputation, :providers_available)).to(eq(10))
  end
end
