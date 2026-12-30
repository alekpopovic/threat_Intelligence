# frozen_string_literal: true

require "tmpdir"
require "threat_intelligence"

# Independent SQLite databases and CSV inputs. Includes generation, import and verification.
count = Integer(ARGV.fetch(0, "50000000"))
workers = Integer(ARGV.fetch(1, "5"))
raise ArgumentError unless workers.between?(1, 16) && count.between?(workers, 4_294_967_295)

started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
Dir.mktmpdir do |dir|
  processes = workers.times.map do |i|
    fork do
      first = i * count / workers + 1
      last = (i + 1) * count / workers
      path = File.join(dir, "#{i}.csv")
      db = File.join(dir, "#{i}.db")
      File.open(path, "w") do |io|
        io.puts("type,value")
        (first..last).each { |n| io.puts("asn,#{n}") }
      end
      store = ThreatIntelligence::SQLiteFeed.new(db, [])
      raise "Count mismatch" unless store.replace([path]) == last - first + 1
      store.close
      store = ThreatIntelligence::SQLiteFeed.new(db, [], read_only: true)
      [first, (first + last) / 2, last].each { |n| raise "Missing sample" unless store.lookup(:asn, n.to_s) }
      raise "Overlap" if store.lookup(:asn, (first - 1).to_s)

      store.close
      SQLite3::Database.new(db, readonly: true) do |connection|
        raise "Integrity error" unless connection.get_first_value("PRAGMA quick_check") == "ok"
      end
      exit!(0)
    end
  end
  results = processes.map { |pid| Process.wait2(pid).last.success? }
  abort "Shard failure" unless results.all?

  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  puts JSON.generate(rows: count, databases: workers, seconds: elapsed.round(3), rows_per_second: (count / elapsed).round,
    database_bytes: Dir.glob(File.join(dir, "*.db")).sum { |path| File.size(path) })
end
