# frozen_string_literal: true

require "tmpdir"
require "threat_intelligence/engine"
require "rack/test"

class EngineHost < Rails::Application
  config.root = Dir.mktmpdir("ti-host")
  config.secret_key_base = SecureRandom.hex(64)
  config.logger = Logger.new(File::NULL)
  config.eager_load = true
  config.action_controller.allow_forgery_protection = true
  config.hosts = ["example.org"]
end
EngineHost.initialize!
engine = ThreatIntelligence::Engine
EngineHost.routes.draw { mount ThreatIntelligence::Engine => "/tools/ti" }
client = Rack::Test::Session.new(Rack::MockSession.new(EngineHost))
client.get("/tools/ti/")
raise "Dashboard must be private" unless client.last_response.status == 403

engine.access = ->(request) { request.get_header("HTTP_X_ACCESS") == "admin" }
client.header("X-Access", "admin")
client.get("/tools/ti/")
html = client.last_response.body
raise "Dashboard failed" unless client.last_response.ok? && html.include?("/tools/ti/script")
raise unless client.last_response.headers["cache-control"].include?("no-store")

csrf = html[/name="csrf-token" content="([^"]+)"/, 1]
raise "Expected CSRF token" unless csrf
%w[style script activity].each do |action|
  client.get("/tools/ti/#{action}")
  raise "Engine resource unavailable" unless client.last_response.ok? && !client.last_response.body.empty?
end
raise unless JSON.parse(client.last_response.body)["rows"].empty?

client.header("Content-Type", "application/json")
payload = JSON.generate(ti_indicator: "http://example.org/login?secret=HIDDEN")
client.post("/tools/ti/analyze", payload)
raise "Missing CSRF accepted" unless client.last_response.status == 422

client.header("X-CSRF-Token", csrf)
client.post("/tools/ti/analyze", payload)
raise "Analysis failed" unless client.last_response.ok? && JSON.parse(client.last_response.body)["verdict"] == "suspicious"

client.get("/tools/ti/activity")
body = client.last_response.body
raise "Unexpected sensitive values" if body.include?("HIDDEN") || body.include?("/login")
raise unless JSON.parse(body)["rows"].size == 1

client.header("X-Access", "guest")
client.get("/tools/ti/activity")
raise if client.last_response.status != 403
puts "Mounted dashboard, asset loading, CSRF, authorization and redaction passed"
