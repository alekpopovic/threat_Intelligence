# frozen_string_literal: true

require "threat_intelligence/records"
require "tmpdir"

count = Integer(ARGV.fetch(0, "1000000"))
raise ArgumentError unless count.between?(25, 10_000_000)

Dir.mktmpdir do |dir|
  ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: File.join(dir, "test.db"))
  ActiveRecord::Migration.verbose = false
  ActiveRecord::MigrationContext.new(File.expand_path("../rails/migrations", __dir__)).up
  store = ThreatIntelligence::RecordStore.new(organization: "bench")
  item = store.scope(ThreatIntelligence::Records::Indicator).create!(fingerprint: "test", kind: "domain", value: "example.org", host: "example.org")
  now = Time.now.utc
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  start = clock.call
  count.times.each_slice(1000) do |indices|
    rows = indices.map do |i|
      at = now - i
      verdict = i.even? ? "suspicious" : "unknown"
      { organization: "bench", indicator_id: item.id, uid: i.to_s, observed_at: at, day: at.to_date,
        review: i.even?, verdict: verdict, payload: { at: at.iso8601, target: "example.org", verdict: verdict } }
    end
    ThreatIntelligence::Records::Analysis.insert_all!(rows)
  end
  inserted = clock.call
  response = store.page("days" => 0)
  raise unless response[:total] == count && response[:rows].size == 15 && response[:daily].sum(&:last) == count

  puts JSON.generate(rows: count, insert_seconds: (inserted - start).round(3), page_seconds: (clock.call - inserted).round(3))
ensure
  ActiveRecord::Base.connection_pool.disconnect!
end
