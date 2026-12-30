# frozen_string_literal: true

module ThreatIntelligence
  # Legacy reputation checks for individual hosts.
  module Checkers
    # Combine VirusTotal and AbuseIPDB responses for an address.
    class IPReputation
      def initialize(vt_client: Clients::VirusTotal.new, abuse_client: Clients::AbuseIPDB.new)
        @vt_client = vt_client
        @abuseipdb_client = abuse_client
      end

      # Return address metadata and reputation, skipping local addresses.
      def check(ip, deadline: Deadline.new, vt: nil, abuse: nil)
        address = Target.ip(ip.to_s.strip)

        return { error: "Invalid IP address format" } unless address

        ip = address.to_s

        return { ip: ip, is_private: true, reputation: Reputation.summarize } if Target.local?(address)

        vt ||= deadline.call { @vt_client.analyze_ip(ip) }
        abuse ||= deadline.call { @abuseipdb_client.check_ip(ip) }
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
        ThreatIntelligence.logger.error("IP check failed: #{e.class}")
        { error: "Lookup failed", ip: ip }
      end
    end
  end
end
