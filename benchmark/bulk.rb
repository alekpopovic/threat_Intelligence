# frozen_string_literal: true

require "threat_intelligence"

class SimulatedFeed
  def lookup(_type, value)
    sleep(0.005)
    raise IOError if value == "3"

    { reputation_score: 75 }
  end
end

workers = Integer(ARGV.fetch(0, "5"))
count = Integer(ARGV.fetch(1, "200"))
config = ThreatIntelligence::Config.new
config.virustotal_api_key = config.redis_url = nil
config.provider_options = {}
registry = ThreatIntelligence::Registry.new.register(:simulation, types: [:asn], client: SimulatedFeed.new)
service = ThreatIntelligence::Service.new(config: config, registry: registry)
targets = %w[AS1 AS1 AS2 AS3 AS4].cycle.lazy.take(count)
failures = 0
first = nil
start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
service.each_result(targets, max_concurrency: workers) do |row|
  row.to_json
  first ||= Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
  failures += 1 if row[:status] == "failed"
end
elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
service.close
peak = File.read("/proc/self/status")[/^VmHWM:\s+(\d+)/, 1]&.to_i if File.exist?("/proc/self/status")
puts JSON.generate(workers: workers, rows: count, failures: failures, rows_per_second: (count / elapsed).round,
  first_jsonl_ms: (first * 1000).round(2), peak_kib: peak)
