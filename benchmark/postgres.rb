# frozen_string_literal: true

require "threat_intelligence"
require "pg"
require "tmpdir"

count = Integer(ARGV.fetch(0, "100000"))
raise ArgumentError unless count.between?(2, 100_000_000)

config = ThreatIntelligence::Config.new
config.storage = :postgresql
config.database_url = ENV.fetch("TI_TEST_POSTGRES")
schema = "ti_bench_#{SecureRandom.hex(8)}"
PG.connect(config.database_url) do |db|
  db.exec("CREATE SCHEMA #{schema}")
  original = ENV["PGOPTIONS"]
  ENV["PGOPTIONS"] = "-c search_path=#{schema}"
  store = nil
  Dir.mktmpdir do |directory|
    file = File.join(directory, "input.csv")
    File.open(file, "w") do |io|
      io.puts("type,value")
      count.times { |n| io.puts("asn,#{n + 1}") }
    end
    store = ThreatIntelligence::PostgresFeed.new(config)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    raise "Wrong count" unless store.replace([file]) == count

    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    [1, count / 2, count].each { |id| raise "Missing sample" unless store.lookup(:asn, id.to_s) }
    raise "Unexpected sample" if store.lookup(:asn, (count + 1).to_s)

    puts JSON.generate(rows: count, seconds: elapsed.round(3), rows_per_second: (count / elapsed).round)
  end
ensure
  store&.close
  ENV["PGOPTIONS"] = original
  db.exec("DROP SCHEMA #{schema} CASCADE")
end
