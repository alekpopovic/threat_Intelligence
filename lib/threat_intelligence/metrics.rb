# frozen_string_literal: true

module ThreatIntelligence
  class Metrics
    def initialize(io: nil, tracer: nil, notifications: nil)
      @io = io
      @tracer = tracer
      @notifications = notifications
      @mutex = Mutex.new
      @counters = Hash.new(0)
    end

    def call(event)
      name = event.fetch(:event)
      provider = event.fetch(:provider)
      @mutex.synchronize do
        @counters[[name, provider]] += 1
        @counters[[:duration_seconds, provider]] += event[:seconds] if event[:seconds]
        @io&.puts(event.to_json)
      end
      @notifications&.instrument("threat_intelligence.#{name}", event)
      @tracer&.in_span("threat_intelligence.#{name}") do |span|
        event.each { |key, value| span.set_attribute(key.to_s, value.to_s) }
      end
    end

    def prometheus
      @mutex.synchronize do
        @counters.map do |(name, provider), value|
          "threat_intelligence_#{name}_total{provider=\"#{provider}\"} #{value}\n"
        end.join
      end
    end
  end
end
