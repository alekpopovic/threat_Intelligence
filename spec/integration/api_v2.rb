# frozen_string_literal: true

require "threat_intelligence/api_v2"
require "rack/mock"

api = ThreatIntelligence::APIv2
tokens = ThreatIntelligence::Records::Token
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Migration.verbose = false
root = File.join(File.dirname($LOADED_FEATURES.find { |f| f.end_with?("/rails/api_v2.rb") }), "migrations")
ActiveRecord::MigrationContext.new(root).up
ThreatIntelligence::HostJob.queue_adapter = :inline
token = tokens.issue(organization: "one", actor: "client", permissions: tokens::PERMISSIONS, expires_at: Time.now + 3600)
reader = tokens.issue(organization: "two", actor: "reader", permissions: ["read"], expires_at: Time.now + 3600)
client = Rack::MockRequest.new(api.new)
request = lambda do |path, code = 200, value = token, data = nil, method = nil|
  response = client.request(method || (data ? "POST" : "GET"), "/#{path}", "HTTP_AUTHORIZATION" => "Bearer #{value}",
    "CONTENT_TYPE" => "application/json", input: JSON.generate(data))
  raise "#{path} returned #{response.status}" unless response.status == code && response["x-request-id"]
  raise if response.body.include?("SECRET")

  JSON.parse(response.body)
end
%w[health readiness version providers feeds statistics metrics reports openapi.json].each { |path| request.call(path) }
request.call("analyze", 403, reader, target: "::1")
request.call("analyze", 200, token, target: "http://example.org/login?SECRET")
request.call("bulk", 200, token, targets: ["::1", "example.org"])
request.call("bulk", 400, token, targets: ["::1"] * 101)
id = request.call("indicators").first.fetch("id")
request.call("indicators/#{id}/history")
request.call("indicators/#{id}/lifecycle", 200, token, { state: "revoked" }, "PATCH")
raise unless request.call("indicators/#{id}")["state"] == "revoked"
request.call("indicators/#{id}", 404, reader)
raise unless request.call("indicators", 200, reader).empty?
alert = request.call("alerts").first
request.call("alerts/#{alert.fetch("id")}", 200, token, { "status" => "acknowledged", "lock_version" => alert.fetch("lock_version") }, "PATCH")
request.call("jobs", 400, token, target: "https://example.org/SECRET")
uid = request.call("jobs", 202, token, target: "example.org").fetch("uid")
raise unless request.call("jobs/#{uid}")["status"] == "completed"
request.call("jobs/#{uid}", 404, reader)
tokens.revoke(token)
request.call("health", 401)
client = Rack::MockRequest.new(api.new(per_minute: 1))
request.call("indicators", 429, reader)
tokens.update_all(expires_at: Time.now - 1)
request.call("indicators", 401, reader)
puts "API v2 scopes, quotas, tenant boundaries, redaction, jobs, expiry and revocation passed"

if ENV["TI_TEST_REDIS"]
  redis = Redis.new(url: ENV.fetch("TI_TEST_REDIS"))
  fresh = tokens.issue(organization: "one", actor: "client", permissions: ["read"], expires_at: Time.now + 3600)
  client = Rack::MockRequest.new(api.new(per_minute: 1, redis: redis))
  request.call("indicators", 200, fresh)
  client = Rack::MockRequest.new(api.new(per_minute: 1, redis: redis))
  request.call("indicators", 429, fresh)
  redis.close
  puts "Redis quota shared across API instances"
end
