# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      # Search for matching ThreatFox indicators.
      module ThreatFox
        private

        def fetch_evidence(type, value)
          response = post("https://threatfox-api.abuse.ch/api/v1/", { "Auth-Key" => @key },
            { query: "search_ioc", search_term: value, exact_match: true })
          return match(false) if %w[no_result no_results].include?(response["query_status"])
          raise InvalidResponseError, "Invalid ThreatFox response" unless response["query_status"] == "ok"

          rows = records!(response["data"], "ioc")
          match(rows.any? do |row|
            type == :domain ? Target.normalize(row["ioc"]) == Target.normalize(value) : row["ioc"] == value
          end)
        end
      end
    end
  end
end
