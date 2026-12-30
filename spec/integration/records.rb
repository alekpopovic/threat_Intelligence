# frozen_string_literal: true

require "tmpdir"
require "threat_intelligence/records"
require "generators/threat_intelligence/install_generator"

Dir.mktmpdir do |root|
  Dir.mkdir(File.join(root, "config"))
  routes = File.join(root, "config/routes.rb")
  File.write(routes, "Rails.application.routes.draw do\nend\n")
  2.times { ThreatIntelligence::InstallGenerator.start(["--demo", "--quiet"], destination_root: root) }
  raise unless File.read(routes).scan("mount ThreatIntelligence").size == 1
  raise unless File.read(File.join(root, "config/initializers/threat_intelligence.rb")).include?("Rails.env.development?")
  url = ENV["TI_TEST_POSTGRES"]
  if url
    require "pg"
    db = PG.connect(url)
    schema = "ti_ar_#{SecureRandom.hex(8)}"
    db.exec("CREATE SCHEMA #{schema}")
    ActiveRecord::Base.establish_connection(url: url, schema_search_path: schema)
  else
    ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: File.join(root, "test.sqlite3"))
  end
  ActiveRecord::Migration.verbose = false
  context = ActiveRecord::MigrationContext.new(File.join(root, "db/migrate"))
  context.up
  config = ThreatIntelligence::Config.new
  config.offline = true
  config.rules = ThreatIntelligence::Rules.new([{ name: "review", confidence_below: 50, action: :review }])
  store = config.activity = ThreatIntelligence::RecordStore.new(organization: "team1")
  other = ThreatIntelligence::RecordStore.new(organization: "team2")
  2.times { ThreatIntelligence.analyze("http://example.org/SECRET?SECRET", config: config) }
  models = ThreatIntelligence::Records
  raise unless store.recent.size == 2 && other.recent.empty?
  raise if JSON.generate(store.recent).include?("SECRET")
  raise unless store.scope(models::Indicator).count == 1 && store.scope(models::Evidence).exists?
  raise unless store.scope(models::Detection).count == 2 && store.scope(models::AuditEvent).count == 2
  page = store.page("days" => 0, "sort" => "risk", "providers" => true, "ti_search" => "example")
  raise unless page[:total] == 2 && page[:daily].first.last == 2 && page[:outcomes].any?
  raise unless store.page("ti_search" => "%")[:total].zero?
  uid = store.recent.first.fetch(:analysis_id)
  raise unless store.detail(uid)[:history].size == 2
  begin
    other.detail(uid)
    raise "Cross-organization lookup succeeded"
  rescue ActiveRecord::RecordNotFound
    # Expected.
  end
  config.blocklist = ["blocked.example.org"]
  2.times { ThreatIntelligence.analyze("blocked.example.org", config: config) }
  alert = store.cases("alert").find { |row| row["target"] == "blocked.example.org" }
  raise unless alert["occurrences"] == 2 && other.cases("alert").empty?
  saved = store.update_case(alert["id"], alert.merge("ti_note" => "Review", "label" => "malicious", "promote" => "incident",
    "owner" => "analyst", "due_at" => (Time.now.utc - 50).iso8601))
  raise unless store.quality.first[:label] == "malicious" && other.quality.empty?
  raise unless saved.status == "investigating" && store.cases("incident").one?
  raise unless store.case_detail(saved.id)[:notes].first.last == "Review"
  begin
    store.update_case(saved.id, alert)
    raise "Stale update succeeded"
  rescue ActiveRecord::StaleObjectError
    # Expected.
  end
  2.times { store.escalate! }
  raise unless saved.reload.priority == "critical"
  raise unless store.overview(admin: true)[:audit].any?
  store.lifecycle(store.scope(models::Indicator).first.id, "disputed")
  store.scope(models::Analysis).update_all(observed_at: Time.now.utc - 900_000)
  count = store.cleanup(days: 1)
  raise unless count.positive? && store.cleanup(days: 1, apply: true) == count
  context.down(0)
  puts "Generated installer, reversible migration, persistence, privacy and organization scopes passed"
ensure
  ActiveRecord::Base.connection_pool.disconnect! if ActiveRecord::Base.connected?
  if db
    db.exec("DROP SCHEMA #{schema} CASCADE")
    db.close
  end
end
