# frozen_string_literal: true

require "tmpdir"
require "threat_intelligence"

Dir.mktmpdir do |dir|
  path = File.join(dir, "feed.csv")
  File.write(path, "type,value\ncidr,192.0.2.0/24\ndomain,fixture.test\ncidr,2001:db8::/32\n")
  config = ThreatIntelligence::Config.new
  config.offline = true
  config.storage = :sqlite
  config.database_path = File.join(dir, "feed.db")
  config.local_feeds = [path]
  2.times do
    ThreatIntelligence.with_service(config: config) do |service|
      ["192.0.2.1", "2001:db8::1", "fixture.test"].each do |value|
        raise "Missing indicator" unless service.analyze(value).malicious?
      end
      raise "Unexpected match" if service.analyze("other.test").malicious?
      raise "Reload failed" unless service.reload_local_feeds!([path]) == 3
    end
    config.local_feeds = []
  end
end
