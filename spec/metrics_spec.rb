# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Metrics) do
  it "records request timing and cache hits without target or credential values" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "secret"
    config.cache_store = :memory
    io = StringIO.new
    span = double
    tracer = double
    events = double
    allow(tracer).to(receive(:in_span).and_yield(span))
    allow(span).to(receive(:set_attribute))
    allow(events).to(receive(:instrument))
    config.observer = described_class.new(io: io, tracer: tracer, notifications: events)
    service = ThreatIntelligence::Service.new(config: config)
    stub_request(:get, %r{/files/}).to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"undetected":1}}}}')
    2.times { service.analyze("a" * 32) }
    expect(config.observer.prometheus).to(include("cache_hit_total", "duration_seconds_total", "request_total"))
    expect(io.string).not_to(include("secret"))
    expect(io.string).not_to(include("a" * 32))
    expect(events).to(have_received(:instrument).at_least(:once))
    expect(span).to(have_received(:set_attribute).at_least(:once))
    service.close
  end
end
