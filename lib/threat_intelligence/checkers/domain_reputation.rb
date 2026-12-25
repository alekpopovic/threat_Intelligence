# frozen_string_literal: true

module ThreatIntelligence
  module Checkers
    class DomainReputation
      def initialize
        @vt_client = Clients::VirusTotal.new
        @url_classifier = URLClassifier.new
      end

      def check(domain)
        domain = sanitize_domain(domain)

        return { error: "Invalid domain format" } unless valid_domain?(domain)

        vt = @vt_client.analyze_domain(domain)
        {
          domain: domain,
          timestamp: Time.now.iso8601,
          reputation: Reputation.summarize(vt[:reputation_score]).merge(
            malicious_detections: vt[:malicious],
            suspicious_detections: vt[:suspicious],
          ),
          dns_info: get_dns_info(domain),
          virustotal: vt,
          classification: @url_classifier.classify("https://#{domain}"),
        }
      rescue StandardError => e
        ThreatIntelligence.logger.error("Domain check failed: #{e.message}")
        { error: e.message, domain: domain }
      end

      private

      def sanitize_domain(domain)
        domain.to_s.strip.downcase.gsub(%r{^https?://}, "").split("/").first
      end

      def valid_domain?(domain)
        domain.match?(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i)
      end

      def get_dns_info(domain)
        resolver = Resolv::DNS.new

        {
          a_records: resolver.getaddresses(domain).map(&:to_s),
          mx_records: resolver.getresources(domain, Resolv::DNS::Resource::IN::MX).map { |r| r.exchange.to_s },
        }
      rescue StandardError => e
        { error: e.message }
      ensure
        resolver&.close
      end
    end
  end
end
