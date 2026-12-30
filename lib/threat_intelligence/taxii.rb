# frozen_string_literal: true

module ThreatIntelligence
  # HTTPS reader for an authorized TAXII collection objects endpoint.
  class TAXII < Clients::BaseAPI
    # Media type used for TAXII requests.
    MIME = "application/taxii+json;version=2.1"

    def initialize(endpoint:, token: nil, config: ThreatIntelligence.config)
      @endpoint = URI.parse(endpoint)
      unless @endpoint.is_a?(URI::HTTPS) && @endpoint.hostname && !@endpoint.userinfo && !@endpoint.query &&
          !@endpoint.fragment && @endpoint.path.end_with?("/objects/")
        raise ArgumentError, "Expected HTTPS collection objects endpoint"
      end
      raise ArgumentError if token && !token.match?(/\A[!-~]+\z/)

      @headers = { "Accept" => MIME }
      @headers["Authorization"] = "Bearer #{token}" if token
      super(config: config, provider: :taxii)
    end

    # Display client identity without exposing its credentials.
    def inspect
      "#<ThreatIntelligence::TAXII>"
    end

    # Yield each response as a bundle. Invalid or repeated cursors raise an error.
    def each_bundle(max_pages: 100)
      return enum_for(:each_bundle, max_pages: max_pages) unless block_given?
      raise ArgumentError unless max_pages.is_a?(Integer) && max_pages.positive?

      uri = @endpoint.dup
      seen = Set.new
      max_pages.times do
        page = request_json(uri, @headers)
        objects = page.fetch("objects", [])
        unless objects.is_a?(Array) && objects.all? { |item| item.is_a?(Hash) } && [true, false].include?(page.fetch("more", false))
          raise Clients::InvalidResponseError, "Invalid TAXII envelope"
        end
        yield({ "type" => "bundle", "id" => "bundle--#{SecureRandom.uuid}", "objects" => objects })
        return unless page["more"]

        cursor = page["next"]
        unless cursor.is_a?(String) && cursor.bytesize.between?(1, 4096) && seen.add?(cursor)
          raise Clients::InvalidResponseError, "Invalid TAXII cursor"
        end
        uri.query = URI.encode_www_form(next: cursor)
      end
      raise Clients::InvalidResponseError, "TAXII page limit exceeded"
    end
  end
end
