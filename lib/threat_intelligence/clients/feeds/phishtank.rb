# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    module Feeds
      # Check a URL against PhishTank records.
      module PhishTank
        private

        def fetch_evidence(_type, value)
          result = post("https://checkurl.phishtank.com/checkurl/", { "User-Agent" => "threat-intelligence-ruby/#{VERSION}" },
            { url: value, app_key: @key, format: "json" }, form: true)["results"]
          raise InvalidResponseError, "Invalid PhishTank response" unless result.is_a?(Hash)
          return match(false) if result["in_database"] == false

          raise InvalidResponseError, "Unrelated URL" if result.key?("url") && result["url"] != value

          flags = result.values_at("verified", "valid")
          unless result["in_database"] == true && flags.all? { |v| [true, false, "y", "n"].include?(v) }
            raise InvalidResponseError, "Invalid PhishTank flags"
          end

          match(flags.all? { |v| [true, "y"].include?(v) })
        end
      end
    end
  end
end
