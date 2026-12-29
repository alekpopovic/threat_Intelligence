# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      module ThreatFox
        private

        def fetch_evidence(_type, value)
          response = post("https://threatfox-api.abuse.ch/api/v1/", { "Auth-Key" => @key },
            { query: "search_ioc", search_term: value, exact_match: true })
          return match(false) if %w[no_result no_results].include?(response["query_status"])
          raise APIError, "Invalid ThreatFox response" unless response["query_status"] == "ok"

          match(records!(response["data"], "ioc").any?)
        end
      end
    end
  end
end
