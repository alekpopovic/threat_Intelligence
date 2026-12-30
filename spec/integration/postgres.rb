# frozen_string_literal: true

require "threat_intelligence"
require "tmpdir"
require "pg"

config = ThreatIntelligence::Config.new
config.database_url = ENV.fetch("TI_TEST_POSTGRES")
config.storage = :postgresql
schema = "ti_test_#{SecureRandom.hex(8)}"
PG.connect(config.database_url) do |db|
  db.exec("CREATE SCHEMA #{schema}")
  original = ENV["PGOPTIONS"]
  ENV["PGOPTIONS"] = "-c search_path=#{schema}"
  Dir.mktmpdir do |dir|
    path = File.join(dir, "feed.csv")
    File.write(path, "type,value\ncidr,192.0.2.0/24\nchannel,bad\n")
    store = ThreatIntelligence::PostgresFeed.new(config.validate!)
    begin
      store.replace([path])
      raise "Invalid file accepted"
    rescue ArgumentError
      raise if store.lookup(:ip, "192.0.2.4")
    end
    File.write(path, "type,value\ncidr,192.0.2.0/24\ncidr,2001:db8::/32\ndomain,example.test\ndomain,example.test\n")
    raise unless store.replace([path]) == 3 && store.update(add: [path]).zero?
    threads = Array.new(6) { Thread.new { 20.times { raise unless store.lookup(:ip, "2001:db8::1") } } }
    store.replace([path])
    threads.each(&:value)
    ThreatIntelligence.with_service(config: config) do |service|
      raise unless service.analyze("192.0.2.1").malicious?
      raise unless service.update_local_feeds!(remove: [path]) == 3
      raise unless service.reload_local_feeds!([path]) == 3
    end
    raise unless store.prune_expired!.zero?
  ensure
    store&.close
  end
ensure
  ENV["PGOPTIONS"] = original
  db.exec("DROP SCHEMA #{schema} CASCADE")
end
