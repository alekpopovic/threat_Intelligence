# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    # IP reputation client for AbuseIPDB.
    class AbuseIPDB < BaseAPI
      # AbuseIPDB API endpoint.
      BASE_URL = "https://api.abuseipdb.com/api/v2"

      # Request the abuse confidence score and supporting metadata.
      def check_ip(ip)
        return { error: "Provider disabled or missing key", status: "disabled" } unless api_key_configured?

        fetch_with_cache("abuseipdb:#{ip}") do
          uri = URI("#{BASE_URL}/check")
          uri.query = URI.encode_www_form({ ipAddress: ip, maxAgeInDays: 90 })
          headers = { "Key" => @config.abuseipdb_api_key }

          result = make_request(uri, headers)
          parse_response(result, ip)
        end
      end

      private

      def api_key_configured?
        @config.enabled?(:abuseipdb)
      end

      def parse_response(response, ip)
        data = response["data"]
        if data.key?("ipAddress") && Target.ip(data["ipAddress"].to_s) != Target.ip(ip)
          raise InvalidResponseError, "Unrelated IP"
        end
        %w[countryCode usageType isp domain].each do |field|
          raise InvalidResponseError, "Invalid AbuseIPDB field" unless data[field].nil? || data[field].is_a?(String)
        end
        %w[isWhitelisted isTor].each do |field|
          raise InvalidResponseError, "Invalid AbuseIPDB flag" unless [nil, true, false].include?(data[field])
        end
        reports = data.fetch("totalReports", 0)
        raise InvalidResponseError, "Invalid report count" unless reports.is_a?(Integer) && reports >= 0

        confidence = data["abuseConfidenceScore"]
        unless confidence.is_a?(Integer) && (0..100).cover?(confidence)
          raise InvalidResponseError, "Invalid AbuseIPDB confidence"
        end

        {
          abuse_confidence_score: confidence,
          country_code: data["countryCode"],
          usage_type: data["usageType"],
          isp: data["isp"],
          domain: data["domain"],
          total_reports: reports,
          is_whitelisted: data["isWhitelisted"] || false,
          is_tor: data["isTor"] || false,
        }
      end
    end
  end
end
