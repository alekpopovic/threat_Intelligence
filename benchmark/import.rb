# frozen_string_literal: true

require "threat_intelligence"
require "tmpdir"

count = Integer(ARGV.fetch(0, "1000000"))
raise ArgumentError unless count.between?(2, 4_294_967_294)

Dir.mktmpdir do |directory|
  input = File.join(directory, "feed.csv")
  database = File.join(directory, "feed.db")
  File.open(input, "w") do |file|
    file.puts("type,value")
    count.times { |n| file.puts("asn,#{n + 1}") }
  end
  store = ThreatIntelligence::SQLiteFeed.new(database, [])
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  started = clock.call
  raise "Unexpected import count" unless store.replace([input]) == count

  elapsed = clock.call - started
  store.close
  store = ThreatIntelligence::SQLiteFeed.new(database, [])
  random = Random.new(140)
  samples = [1, count / 2, count] + Array.new(100) { random.rand(1..count) }
  samples.each { |n| raise "Missing row" unless store.lookup(:asn, n.to_s) }
  raise "Unexpected match" if store.lookup(:asn, (count + 1).to_s)

  store.close
  SQLite3::Database.new(database, readonly: true) do |db|
    raise "Database integrity failed" unless db.get_first_value("PRAGMA quick_check") == "ok"
  end
  peak = File.read("/proc/self/status")[/^VmHWM:\s+(\d+)/, 1].to_i if File.exist?("/proc/self/status")
  puts JSON.generate(rows: count, seconds: elapsed.round(3), rows_per_second: (count / elapsed).round,
    peak_kib: peak, database_bytes: File.size(database))
end
