# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      # Query the configured MISP instance for matching attributes.
      module MISP
        private

        def fetch_evidence(_type, value)
          endpoint = URI(@options.fetch(:endpoint))
          raise InvalidResponseError, "Invalid MISP endpoint" if endpoint.query || endpoint.fragment || endpoint.userinfo

          result = post("#{endpoint.to_s.delete_suffix("/")}/attributes/restSearch",
            { "Authorization" => @key, "Accept" => "application/json" },
            { returnFormat: "json", value: value, to_ids: true, limit: 50 })
          data = result["response"]
          raise InvalidResponseError, "Invalid MISP response" unless data.is_a?(Hash)

          rows = records!(data["Attribute"], "value")

          { attribute_count: rows.count { |row| row["value"] == value } }
        end
      end
    end
  end
end
