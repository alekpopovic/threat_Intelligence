# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      # Check a URL against URLhaus records.
      module URLhaus
        private

        def fetch_evidence(_type, value)
          response = post("https://urlhaus-api.abuse.ch/v1/url/", { "Auth-Key" => @key }, { url: value }, form: true)
          return match(false) if response["query_status"] == "no_results"
          unless response["query_status"] == "ok" && %w[online offline unknown].include?(response["url_status"])
            raise InvalidResponseError, "Invalid URLhaus response"
          end

          raise InvalidResponseError, "Unrelated URL" if response.key?("url") && response["url"] != value

          match(response["url_status"] == "online")
        end
      end
    end
  end
end
