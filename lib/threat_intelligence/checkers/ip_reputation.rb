# frozen_string_literal: true

module ThreatIntelligence
  module Checkers
    class IPReputation
      def initialize
        @vt_client = Clients::VirusTotal.new
        @abuseipdb_client = Clients::AbuseIPDB.new
      end

      def check(ip)
        ip = ip.to_s.strip

        return { error: "Invalid IP address format" } unless valid_ip?(ip)

        return { ip: ip, is_private: true, reputation: Reputation.summarize } if private_ip?(ip)

        vt = @vt_client.analyze_ip(ip)
        abuse = @abuseipdb_client.check_ip(ip)
        confidence = abuse[:abuse_confidence_score]
        {
          ip: ip,
          timestamp: Time.now.iso8601,
          reputation: Reputation.summarize(vt[:reputation_score], confidence && 100 - confidence).merge(
            malicious_detections: vt[:malicious],
            abuse_reports: abuse[:total_reports],
            is_tor: abuse[:is_tor],
          ),
          is_private: false,
          virustotal: vt,
          abuseipdb: abuse,
          geolocation: { country: vt[:country] || abuse[:country_code], asn: vt[:asn], isp: abuse[:isp] },
        }
      rescue StandardError => e
        ThreatIntelligence.logger.error("IP check failed: #{e.message}")
        { error: e.message, ip: ip }
      end

      private

      def valid_ip?(ip)
        IPAddr.new(ip)
        true
      rescue IPAddr::InvalidAddressError
        false
      end

      def private_ip?(ip)
        addr = IPAddr.new(ip)
        addr.private?
      rescue StandardError
        false
      end
    end
  end
end
