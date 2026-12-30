# frozen_string_literal: true

module ThreatIntelligence
  module Checkers
    # Gather DNS and provider evidence for a domain.
    class DomainReputation
      def initialize(config: ThreatIntelligence.config, vt_client: Clients::VirusTotal.new)
        @vt_client = vt_client
        @config = config
        @url_classifier = URLClassifier.new(config: config)
      end

      # Return normalized domain details or a lookup error.
      def check(domain, deadline: Deadline.new, vt: nil)
        domain = domain.to_s.strip.downcase

        return { error: "Invalid domain format" } unless Target.domain?(domain)

        if @config.offline || Target.private_host?(domain, @config)
          return { domain: domain, reputation: Reputation.summarize }
        end

        vt ||= deadline.call { @vt_client.analyze_domain(domain) }
        {
          domain: domain,
          timestamp: Time.now.iso8601,
          reputation: Reputation.summarize(vt[:reputation_score]).merge(
            malicious_detections: vt[:malicious],
            suspicious_detections: vt[:suspicious],
          ),
          dns_info: deadline.call { get_dns_info(domain) },
          virustotal: vt,
          classification: @url_classifier.classify("https://#{domain}"),
        }
      rescue StandardError => e
        ThreatIntelligence.logger.error("Domain check failed: #{e.class}")
        { error: "Lookup failed", domain: domain }
      end

      private

      def get_dns_info(domain)
        resolver = Resolv::DNS.new
        resolver.timeouts = @config.timeout

        {
          a_records: resolver.getaddresses(domain).map(&:to_s),
          mx_records: resolver.getresources(domain, Resolv::DNS::Resource::IN::MX).map do |record|
            # @type var record: Resolv::DNS::Resource::IN::MX
            record.exchange.to_s
          end,
        }
      rescue StandardError
        { error: "Lookup failed" }
      ensure
        resolver&.close
      end
    end
  end
end
