# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    class AbuseIPDB < BaseAPI
      BASE_URL = "https://api.abuseipdb.com/api/v2"

      def check_ip(ip)
        return { error: "API key not configured" } unless api_key_configured?

        fetch_with_cache("abuseipdb:#{ip}") do
          uri = URI("#{BASE_URL}/check")
          uri.query = URI.encode_www_form({ ipAddress: ip, maxAgeInDays: 90 })
          headers = { "Key" => ThreatIntelligence.config.abuseipdb_api_key }

          result = make_request(uri, headers)
          parse_response(result)
        end
      end

      private

      def api_key_configured?
        !ThreatIntelligence.config.abuseipdb_api_key.to_s.strip.empty?
      end

      def parse_response(response)
        data = response["data"]
        confidence = data["abuseConfidenceScore"]
        unless confidence.is_a?(Integer) && (0..100).cover?(confidence)
          raise APIError, "Invalid AbuseIPDB confidence"
        end

        {
          abuse_confidence_score: confidence,
          country_code: data["countryCode"],
          usage_type: data["usageType"],
          isp: data["isp"],
          domain: data["domain"],
          total_reports: data["totalReports"] || 0,
          is_whitelisted: data["isWhitelisted"] || false,
          is_tor: data["isTor"] || false,
        }
      end
    end
  end
end
