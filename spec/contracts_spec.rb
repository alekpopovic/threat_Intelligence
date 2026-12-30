# frozen_string_literal: true

RSpec.describe("HTTP adapter contracts") do
  providers = ThreatIntelligence::Clients::Feed::TYPES.keys - [:spamhaus]
  (providers + [:virustotal, :abuseipdb]).each do |name|
    it "reports malformed replies, outages, authentication and quota failures for #{name} without exposing credentials" do
      config = ThreatIntelligence::Config.new
      config.provider_options = { name => { enabled: true, key: "PRIVATE", endpoint: "https://misp.example.org" } }
      config.virustotal_api_key = config.abuseipdb_api_key = "PRIVATE"
      config.cache_store = :memory
      config.retries = 0
      client = case name
      when :virustotal then ThreatIntelligence::Clients::VirusTotal.new(config: config)
      when :abuseipdb then ThreatIntelligence::Clients::AbuseIPDB.new(config: config)
      else ThreatIntelligence::Clients::Feed.new(config: config, provider: name)
      end
      { 200 => "InvalidResponseError", 503 => "ProviderUnavailable", 403 => "AuthenticationError", 429 => "RateLimitError" }.each do |status, expected|
        stub_request(:any, %r{https://}).to_return(status: status, body: "PRIVATE")
        response = case name
        when :virustotal then client.analyze_domain("example.org")
        when :abuseipdb then client.check_ip("8.8.8.8")
        else
          type = ThreatIntelligence::Clients::Feed::TYPES.fetch(name).first
          value = { ip: "8.8.8.8", url: "https://example.org/", domain: "example.org", hash: "a" * 64 }.fetch(type)
          client.lookup(type, value)
        end
        expect(response[:error_type]).to(eq(expected))
        expect(response.to_json).not_to(include("PRIVATE"))
      end
    ensure
      client&.close
    end
  end
end
