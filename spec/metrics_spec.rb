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

RSpec.describe("Prometheus histograms") do
  it "exposes cumulative latency buckets and worker state without targets" do
    metrics = ThreatIntelligence::Metrics.new
    config = ThreatIntelligence::Config.new
    config.offline = true
    config.provider_concurrency = 2
    config.observer = metrics
    ThreatIntelligence.analyze("private.example", config: config)
    metrics.call(event: :response, provider: :test, seconds: 0.2)
    text = metrics.prometheus
    expect(text).to(include('analysis_duration_seconds_count{provider="service"} 1', 'queue_size{provider="service"} 0'))
    expect(text).to(include('le="0.1"} 0', 'le="0.5"} 1', 'le="+Inf"} 1'))
    expect(text).not_to(include("private.example"))
  end
end

RSpec.describe("Observer isolation") do
  it "preserves evidence when an observer raises during client and service events" do
    config = ThreatIntelligence::Config.new
    config.virustotal_api_key = "fixture"
    config.provider_options = {}
    config.cache_store = :memory
    config.observer = ->(_event) { raise IOError }
    allow(ThreatIntelligence.logger).to(receive(:warn))
    stub_request(:get, %r{/files/}).to_return(body: '{"data":{"attributes":{"last_analysis_stats":{"harmless":1}}}}')
    result = ThreatIntelligence.analyze("a" * 64, config: config)
    expect(result.risk_score).to(eq(0))
    expect(result.evidence_quality).to(be_nil)
    expect(ThreatIntelligence.logger).to(have_received(:warn).at_least(:twice))
  end
end

RSpec.describe("Latency monitoring") do
  it "bounds each window, retains cumulative counts and exports durations with limited labels" do
    histogram = double
    allow(histogram).to receive(:record)
    metrics = ThreatIntelligence::Metrics.new(histogram: histogram)
    1025.times { |i| metrics.call(event: :analysis, provider: :service, seconds: i) }
    expect(metrics.snapshot.first).to include(samples: 1024, total: 1025, p50_seconds: 512, p95_seconds: 973, p99_seconds: 1014)
    expect(histogram).to have_received(:record).with(1024, attributes: { "event" => "analysis", "provider" => "service" })
  end

  it "separates the report on stdout from metrics on stderr" do
    %w[json prometheus].each do |format|
      expect { ThreatIntelligence::CLI.run(["check", "example.org", "--offline", "--metrics", format]) }
        .to output(/example.org/).to_stdout.and(output(/analysis/).to_stderr)
    end
  end
end

RSpec.describe("Bounded telemetry") do
  it "omits arbitrary attributes, invalid durations and series above capacity" do
    io = StringIO.new
    metrics = ThreatIntelligence::Metrics.new(io: io, max_series: 1)
    2.times { metrics.call(event: :analysis, provider: :service, target: "PRIVATE", seconds: 0.1) }
    metrics.call(event: :other, provider: :new)
    metrics.call(event: :analysis, provider: :service, seconds: Float::NAN)
    expect(io.string.lines.size).to eq(2)
    expect(io.string).not_to include("PRIVATE")
    expect(metrics.prometheus).not_to include("other")
  end
end

RSpec.describe(ThreatIntelligence::AuditLog) do
  it "verifies an anchored sequence and rejects modifications, reordering and truncation" do
    key = "k" * 32
    io = StringIO.new
    log = described_class.new(io, key: key)
    expect(log.inspect).not_to include(key)
    expect { described_class.new(io, key: "bad") }.to raise_error(ArgumentError)
    ["allow", "block"].each { |policy| log.record(ThreatIntelligence::Result.new(policy: policy)) }
    check = ->(data) { described_class.verify(StringIO.new(data), key: key, expected_head: log.head) }
    expect(check.call(io.string)).to be(true)
    [io.string.reverse, io.string.lines.reverse.join, io.string.lines.first, "[]", io.string.sub("malicious", "unknown")].each do |data|
      expect(check.call(data)).to be(false)
    end
  end
end
