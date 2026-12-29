# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Deadline) do
  let(:config) { ThreatIntelligence::Config.new }

  it "never starts another source after the shared budget expires" do
    now = 0
    deadline = described_class.new(4, clock: -> { now })
    expect(deadline.call { now += 4 }).to(eq(4))
    expect(deadline.call { raise "unexpected invocation" }).to(include(error_type: "DeadlineExceeded"))
  end

  it "keeps earlier evidence and interrupts a blocking provider" do
    config.analysis_timeout = 0.1
    config.virustotal_api_key = nil
    registry = ThreatIntelligence::Registry.new
    registry.register(:fast, types: [:hash], client: double(lookup: { reputation_score: 80 }))
    slow = double
    allow(slow).to(receive(:lookup) { sleep(3) })
    registry.register(:slow, types: [:hash], client: slow)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = ThreatIntelligence.analyze("a" * 32, config: config, registry: registry)
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to(be < 2)
    expect(result.providers[:slow]).to(include(error_type: "DeadlineExceeded", status: "failed"))
    expect(result[:reputation]).to(include(status: "partial", overall_score: 80))
  end

  it "bounds DNS and retry waits within the same budget" do
    config.analysis_timeout = 0.1
    config.cache_store = :memory
    config.provider_options = {}
    config.virustotal_api_key = "fixture"
    stub_request(:get, %r{/domains/}).to_return(status: 429, headers: { "Retry-After" => "3" })
    expect(Resolv::DNS).not_to(receive(:new))
    result = ThreatIntelligence.analyze("example.org", config: config)
    expect(result.providers[:virustotal][:error_type]).to(eq("DeadlineExceeded"))
    expect(result.dig(:dns_info, :error_type)).to(eq("DeadlineExceeded"))
  end

  it "distinguishes a provider timeout from exhaustion of the analysis budget" do
    [nil, 10].each do |budget|
      deadline = described_class.new(budget)
      result = deadline.call { raise Timeout::Error, "SECRET" }
      expect(result).to(eq(error: "Provider timed out", error_type: "ProviderTimeout"))
      expect(deadline.call { :available }).to(eq(:available))
    end
  end

  it "rejects nonpositive budgets" do
    config.analysis_timeout = 0
    expect { config.validate! }.to(raise_error(ArgumentError))
  end
end
