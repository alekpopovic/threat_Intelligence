# frozen_string_literal: true

module ThreatIntelligence
  # Collect analysis and provider events for monitoring.
  class Metrics
    # Upper latency bounds in seconds.
    BUCKETS = [0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30].freeze

    def initialize(io: nil, tracer: nil, notifications: nil, histogram: nil, max_series: 256)
      raise ArgumentError unless max_series.is_a?(Integer) && max_series.between?(1, 10_000)

      @max_series = max_series
      @series = Set.new
      @instrument = histogram
      @windows = Hash.new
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

      return if name.to_s.bytesize > 64 || provider.to_s.bytesize > 64

      event = event.slice(:event, :provider, :seconds, :delay, :queue_size, :active_workers, :circuit_open)
      return unless event.except(:event, :provider).values.all? { |n| n.is_a?(Numeric) && n.real? && n.finite? && n >= 0 }

      @mutex.synchronize do
        pair = [name, provider]
        return if @series.size >= @max_series && !@series.include?(pair)

        @series << pair
        @counters[[name, provider]] += 1
        if event[:seconds]
          duration = event[:seconds]
          window = (@windows[[name, provider]] ||= Array.new)
          window.shift if window.size >= 1024
          window << duration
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
      if event[:seconds]
        @instrument&.record(event[:seconds], attributes: { "event" => name.to_s, "provider" => provider.to_s })
      end
      @notifications&.instrument("threat_intelligence.#{name}", event)
      @tracer&.in_span("threat_intelligence.#{name}") do |span|
        event.each { |key, value| span.set_attribute(key.to_s, value.to_s) }
      end
    end

    # Nearest-rank percentiles for the latest 1,024 durations per series.
    def snapshot
      @mutex.synchronize do
        @counters.map do |(name, provider), count|
          # @type var row: data
          row = { event: name, provider: provider, total: count }
          window = @windows[[name, provider]]
          if window
            values = window.sort
            row[:samples] = values.size
            row[:p50_seconds] = values[(values.size * 0.50).ceil - 1]
            row[:p95_seconds] = values[(values.size * 0.95).ceil - 1]
            row[:p99_seconds] = values[(values.size * 0.99).ceil - 1]
          end
          row
        end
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
