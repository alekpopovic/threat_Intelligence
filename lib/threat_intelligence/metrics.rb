# frozen_string_literal: true

module ThreatIntelligence
  # Collect analysis and provider events for monitoring.
  class Metrics
    # Upper latency bounds in seconds.
    BUCKETS = [0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30].freeze

    def initialize(io: nil, tracer: nil, notifications: nil)
      @io = io
      @tracer = tracer
      @notifications = notifications
      @mutex = Mutex.new
      @counters = Hash.new(0)
      @gauges = Hash.new
      @histograms = Hash.new
    end

    # Count a provider event and forward it to the configured observers.
    def call(event)
      name = event.fetch(:event)
      provider = event.fetch(:provider)
      return unless name.to_s.match?(/\A[a-z_][a-z_0-9]*\z/) && provider.to_s.match?(/\A[a-zA-Z0-9_-]+\z/)

      @mutex.synchronize do
        @counters[[name, provider]] += 1
        if event[:seconds]
          duration = event[:seconds]
          @counters[[:duration_seconds, provider]] += duration
          histogram = (@histograms[[name, provider]] ||= Hash.new(0))
          BUCKETS.each { |limit| histogram[limit] += 1 if duration <= limit }
          histogram[:count] += 1
          histogram[:sum] += duration
        end
        [:queue_size, :active_workers, :circuit_open].each do |key|
          @gauges[[key, provider]] = event[key] if event.key?(key)
        end
        @io&.puts(event.to_json)
      end
      @notifications&.instrument("threat_intelligence.#{name}", event)
      @tracer&.in_span("threat_intelligence.#{name}") do |span|
        event.each { |key, value| span.set_attribute(key.to_s, value.to_s) }
      end
    end

    # Render counters, gauges and latency histograms in Prometheus text format.
    def prometheus
      @mutex.synchronize do
        output = @counters.map do |(name, provider), value|
          "threat_intelligence_#{name}_total{provider=\"#{provider}\"} #{value}\n"
        end
        @gauges.each do |(name, provider), value|
          output << %(threat_intelligence_#{name}{provider="#{provider}"} #{value}\n)
        end
        @histograms.each do |(name, provider), hist|
          metric = "threat_intelligence_#{name}_duration_seconds"
          labels = %(provider="#{provider}")
          BUCKETS.each { |limit| output << %(#{metric}_bucket{#{labels},le="#{limit}"} #{hist[limit]}\n) }
          output << %(#{metric}_bucket{#{labels},le="+Inf"} #{hist[:count]}\n)
          output << %(#{metric}_sum{#{labels}} #{hist[:sum]}\n)
          output << %(#{metric}_count{#{labels}} #{hist[:count]}\n)
        end
        output.join
      end
    end
  end
end
