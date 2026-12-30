# frozen_string_literal: true

require_relative "engine"
require "threat_intelligence/records"

engine = ThreatIntelligence::Engine
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Migration.verbose = false
ActiveRecord::MigrationContext.new(engine.root.join("rails/migrations").to_s).up
EngineHost.env_config["action_dispatch.show_exceptions"] = :none
client = Rack::Test::Session.new(Rack::MockSession.new(EngineHost))
identity = { organization: "team-a", actor: "analyst", role: "viewer" }
engine.access = ->(_request) { identity }
client.get("/tools/ti/")
csrf = client.last_response.body[/name="csrf-token" content="([^"]+)"/, 1]
client.header("Content-Type", "application/json")
client.header("X-CSRF-Token", csrf)
request = lambda do |action, status, data|
  client.post("/tools/ti/#{action}", JSON.generate(data))
  raise "#{action} expected #{status} received #{client.last_response.status}" unless client.last_response.status == status

  JSON.parse(client.last_response.body) if status == 200
end
target = { ti_indicator: "http://private.example.org/login?SECRET", organization: "team-b" }
request.call("analyze", 403, target)
request.call("change", 403, {})
request.call("query", 403, limit: 1000)
identity[:role] = :analyst
uid = request.call("analyze", 200, target).fetch("analysis_id")
alert = request.call("cases", 200, kind: "alert").first
request.call("change", 403, alert.merge("status" => "suppressed"))
request.call("change", 200, alert.merge("status" => "acknowledged"))
identity[:role] = :manager
request.call("change", 409, alert)
request.call("change", 200, alert.merge("status" => "suppressed", "owner" => "analyst", "lock_version" => alert.fetch("lock_version") + 1))
identity[:organization] = "team-b"
raise unless request.call("query", 200, organization: "team-a")["total"].zero?
request.call("query", 404, uid: uid)
request.call("cases", 404, id: alert["id"])
request.call("change", 404, alert)
client.get("/tools/ti/insights")
raise if JSON.parse(client.last_response.body).key?("audit")
identity[:role] = :admin
client.get("/tools/ti/insights")
raise unless JSON.parse(client.last_response.body)["audit"].empty?
identity[:role] = :unknown
request.call("query", 403, {})
puts "Scoped reads, writes, roles, stale edits and cross-organization isolation passed"
