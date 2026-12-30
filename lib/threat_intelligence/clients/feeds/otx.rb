# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    # Lookup implementations for optional online sources.
    module Feeds
      # Read AlienVault pulse counts for context.
      module OTX
        private

        def fetch_evidence(type, value)
          category = case type
          when :hash then "file"
          when :ip then value.include?(":") ? "IPv6" : "IPv4"
          else "domain"
          end
          uri = URI("https://otx.alienvault.com/api/v1/indicators/#{category}/#{value}/general")
          response = request_json(uri, { "X-OTX-API-KEY" => @key })
          info = response["pulse_info"]
          count = info["count"] if info.is_a?(Hash)
          raise InvalidResponseError, "Invalid pulse count" unless count.is_a?(Integer) && count >= 0

          { pulse_count: count }
        end
      end
    end
  end
end
