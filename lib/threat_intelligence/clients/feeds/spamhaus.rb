# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      # Look up domain or address listings.
      module Spamhaus
        private

        def fetch_evidence(type, value)
          raise InvalidResponseError, "Invalid DQS key" unless @key.match?(/\A[a-z0-9-]+\z/i)

          prefix = type == :domain ? "#{value}.#{@key}.dbl" : "#{IPAddr.new(value).reverse.sub(/\.(in-addr|ip6)\.arpa\z/, "")}.#{@key}.zen"
          @rate_limiter.wait_if_needed
          Resolv::DNS.open do |resolver|
            resolver.timeouts = @timeout
            records = resolver.getresources("#{prefix}.dq.spamhaus.net.", Resolv::DNS::Resource::IN::A)
            answers = records.map do |record|
              # @type var record: Resolv::DNS::Resource::IN::A
              record.address.to_s
            end
            raise InvalidResponseError, "Unexpected DQS response" unless answers.all? { |ip| ip.start_with?("127.0.") }

            match(answers.any?)
          end
        end
      end
    end
  end
end
