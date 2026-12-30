# frozen_string_literal: true

# Local-only sample host. Run with rackup -o 127.0.0.1 examples/dashboard.ru
require "tmpdir"
require "threat_intelligence/engine"

class DemoHost < Rails::Application
  config.root = Dir.mktmpdir("ti-dashboard")
  config.eager_load = false
  config.secret_key_base = SecureRandom.hex(64)
  config.logger = Logger.new($stderr)
  config.log_level = :warn
  config.hosts = ["localhost", "127.0.0.1"]
end

DemoHost.initialize!
DemoHost.routes.draw { mount ThreatIntelligence::Engine => "/intel" }
engine = ThreatIntelligence::Engine
engine.access = ->(request) { request.local? }
engine.demo = true
config = engine.settings
config.allowlist = %w[docs.example.org mail.example.org 192.0.2.17]
config.blocklist = %w[blocked.example.org 203.0.113.42]
if ENV["TI_DEMO_RECORDS"] == "1"
  require "threat_intelligence/records"
  ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: File.join(DemoHost.root, "demo.sqlite3"))
  ActiveRecord::Migration.verbose = false
  ActiveRecord::MigrationContext.new(engine.root.join("rails/migrations").to_s).up
  config.activity = ThreatIntelligence::RecordStore.new(organization: "demo")
end
store = config.activity
seed = config.dup
seed.activity = nil
random = Random.new(157)
targets = %w[docs.example.org mail.example.org 192.0.2.17 https://docs.example.org/
             http://portal.example.org/login 203.0.113.42 AS64500 blocked.example.org]
now = Time.now.utc
ThreatIntelligence.with_service(config: seed) do |service|
  [40, 64, 51, 81, 58, 72, 95, 62, 89, 69, 104, 83, 119, 97].each_with_index do |count, day|
    count.times do |n|
      target = targets.sample(random: random)
      if day == 13 && n >= count - 6
        target = %w[AS64500 docs.example.org 192.0.2.17 http://portal.example.org/login 203.0.113.42 blocked.example.org][n - count + 6]
      end
      result = service.analyze(target)
      store.record(result, at: now - (13 - day) * 86_400 - (count - n) * 2)
    end
  end
end
run DemoHost
