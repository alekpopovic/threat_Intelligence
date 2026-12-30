# frozen_string_literal: true

require "threat_intelligence"
require "tmpdir"

rows = Integer(ARGV.fetch(0, "1000000"))
raise ArgumentError unless rows.between?(12, 6_000_000)

Dir.mktmpdir do |dir|
  path = File.join(dir, "records.csv")
  db = File.join(dir, "index.db")
  header = "type,value,source"
  File.write(path, "#{header}\nasn,1,old\nasn,1,shared\n")
  writer = ThreatIntelligence::SQLiteFeed.new(db, [path])
  readers = Array.new(3) { ThreatIntelligence::SQLiteFeed.new(db, [], read_only: true) }
  File.open(path, "w") do |io|
    io.puts(header, "asn,1,new", "asn,1,shared")
    rows.times do |i|
      n = i / 6
      entry = case i % 6
      when 0 then "asn,#{n + 2}"
      when 1 then "domain,d#{n}.test"
      when 2 then "url,https://example.test/item/#{n}"
      when 3 then "hash,#{Digest::SHA256.hexdigest(n.to_s)}"
      when 4 then "ip,2001:db8::#{(n / 65536).to_s(16)}:#{(n % 65536).to_s(16)}"
      else "cidr,2001:db8:#{(n / 65536).to_s(16)}:#{(n % 65536).to_s(16)}::/64"
      end
      io.puts("#{entry},synthetic")
    end
  end

  extra = ARGV.drop(1)
  done = Concurrent::AtomicBoolean.new(false)
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  threads = readers.map do |reader|
    Thread.new do
      count = 0
      max = 0
      loop do
        start = clock.call
        sources = reader.lookup(:asn, "1").fetch(:sources).sort
        max = [max, clock.call - start].max
        raise "Partial snapshot" unless [%w[old shared], %w[new shared]].include?(sources)

        count += 1
        break if done.true?

        sleep(0.005)
      end
      raise "Stale snapshot" unless reader.lookup(:asn, "1").fetch(:sources).sort == %w[new shared]

      [count, max]
    end
  end
  started = clock.call
  begin
    unique = writer.replace([path, *extra])
    raise "Count mismatch" unless extra.empty? ? unique == rows + 1 : unique >= rows + 1
  ensure
    done.make_true
    threads.each(&:join)
    readers.each(&:close)
    writer.close
  end
  elapsed = clock.call - started
  samples = threads.map(&:value)
  raise "Integrity failure" unless ThreatIntelligence::SQLiteFeed.healthy?(db)

  puts JSON.generate(generated: rows, unique: unique, seconds: elapsed.round(3), reads: samples.sum(&:first),
    max_read_ms: (samples.map(&:last).max * 1000).round(1))
end
