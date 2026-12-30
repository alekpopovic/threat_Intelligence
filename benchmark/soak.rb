# frozen_string_literal: true

require "threat_intelligence"

def resident_kib
  return unless File.exist?("/proc/self/status")

  File.read("/proc/self/status")[/^VmRSS:\s+(\d+)/, 1].to_i
end

seconds = Integer(ARGV.fetch(0, "600"))
raise ArgumentError unless seconds.positive?

config = ThreatIntelligence::Config.new
config.offline = true
config.blocklist = ["192.0.2.0/24"]
clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
initial = GC.stat
started = clock.call
count = 0
baseline = nil
peak = 0
threads = Thread.list.size
ThreatIntelligence.with_service(config: config) do |service|
  loop do
    targets = Array.new(64) { |i| i.even? ? "192.0.2.10" : "https://item-#{i + count}.test/path" }
    rows = service.bulk_analyze(targets, max_concurrency: 4)
    raise "Result drift" unless rows.size == targets.size && rows.each_with_index.all? { |row, i| row.malicious? == i.even? && !row[:error] }
    count += rows.size
    if (count % 1024).zero?
      GC.start
      resident = resident_kib
      baseline ||= resident
      peak = [peak, resident].max if resident
      raise "RSS growth exceeded 64 MiB" if baseline && peak - baseline > 65_536
      raise "Worker leak" if Thread.list.size > threads + 4
    end
    break if clock.call - started >= seconds
  end
end
puts JSON.generate(allocations: GC.stat(:total_allocated_objects) - initial[:total_allocated_objects],
  gc_ms: GC.stat(:time) - initial[:time], seconds: seconds, rows: count, baseline_kib: baseline, peak_kib: peak, threads: Thread.list.size)
