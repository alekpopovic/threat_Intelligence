# frozen_string_literal: true

require "threat_intelligence"

abort "Enable only for an authorized provider test indicator" unless ENV["TI_LIVE"] == "1"
name = ENV.fetch("TI_PROVIDER").to_sym
type = ENV.fetch("TI_TYPE").to_sym
value = ENV.fetch("TI_APPROVED_INDICATOR")
config = ThreatIntelligence::Config.new
config.redis_url = nil
config.cache_store = :memory
config.retries = 0
abort "Missing provider credentials" unless config.enabled?(name)

valid = case type
when :ip then ThreatIntelligence::Target.ip(value)
when :domain then ThreatIntelligence::Target.domain?(value)
when :hash then value.match?(/\A[a-f0-9]{64}\z/)
when :url
  uri = ThreatIntelligence::Target.url(value)
  uri && !uri.query && !uri.fragment
end
abort "Invalid fixture" unless valid
begin
  data = case name
  when :virustotal
    client = ThreatIntelligence::Clients::VirusTotal.new(config: config)
    type == :hash ? client.indicator(type, value) : client.public_send("analyze_#{type}", value)
  when :abuseipdb
    abort "IP required" unless type == :ip
    client = ThreatIntelligence::Clients::AbuseIPDB.new(config: config)
    client.check_ip(value)
  else
    client = ThreatIntelligence::Clients::Feed.new(config: config, provider: name)
    client.lookup(type, value)
  end
  ok = !data.empty? && !data[:error]
rescue StandardError
  ok = false
ensure
  client&.close
end
puts JSON.generate(provider: name, verified_at: Time.now.utc.iso8601, success: ok)
exit(1) unless ok
