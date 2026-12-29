# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      module GreyNoise
        private

        def fetch_evidence(_type, value)
          response = request_json(URI("https://api.greynoise.io/v3/community/#{value}"), { "key" => @key })
          raise APIError, "Unrelated IP" if response.key?("ip") && response["ip"] != value

          unless %w[malicious benign unknown suspicious].include?(response["classification"])
            raise APIError, "Invalid GreyNoise classification"
          end

          match(response["classification"] == "malicious").merge(classification: response["classification"])
        end
      end
    end
  end
end
