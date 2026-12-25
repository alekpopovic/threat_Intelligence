# frozen_string_literal: true

require "benchmark/ips"
require "threat_intelligence"

config = ThreatIntelligence::Config.new
config.offline = true
service = ThreatIntelligence::Service.new(config: config)
Benchmark.ips do |benchmark|
  benchmark.config(time: 1, warmup: 1)
  benchmark.report("offline URL") { service.analyze("https://example.org/search?q=demo") }
  benchmark.report("offline IP") { service.analyze("::1") }
end
service.close
