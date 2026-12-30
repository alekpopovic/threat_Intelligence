# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      # Check URL matches with Safe Browsing.
      module SafeBrowsing
        private

        def fetch_evidence(_type, value)
          uri = URI("https://safebrowsing.googleapis.com/v5/urls:search")
          uri.query = URI.encode_www_form(urls: value)
          response = request_json(uri, { "X-Goog-Api-Key" => @key })
          ttl = response["cacheDuration"]
          unless ttl.is_a?(String) && ttl.match?(/\A\d{1,12}(?:\.\d{1,9})?s\z/)
            raise InvalidResponseError, "Invalid cache duration"
          end
          threats = records!(response.fetch("threats", []), "url")
          threats.each do |row|
            types = row["threatTypes"]
            unless types.is_a?(Array) && types.any? && types.all? { |type| type.is_a?(String) && !type.empty? }
              raise InvalidResponseError, "Invalid threat types"
            end
          end
          match(threats.any?).merge(cache_duration: ttl.to_i)
        end
      end
    end
  end
end
