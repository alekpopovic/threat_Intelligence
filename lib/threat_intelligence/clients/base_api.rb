# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    class BaseAPI
      def initialize(config: ThreatIntelligence.config)
        @config = config.validate!
        @cache = Cache.new(config: config)
        @rate_limiter = RateLimiter.new(@config.rate_limit_per_minute)
        @timeout = @config.timeout
      end

      private

      def fetch_with_cache(cache_key)
        cache_key = "threat_intelligence:v2:#{cache_key}"
        cached = @cache.get(cache_key)
        return cached if cached.is_a?(Hash)

        result = yield
        @cache.set(cache_key, result) if result
        result
      rescue APIError => e
        { error: e.message, error_type: e.class.name.split("::").last }
      end

      def make_request(uri, headers = {})
        @rate_limiter.wait_if_needed

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = @timeout
        http.read_timeout = @timeout

        request = Net::HTTP::Get.new(uri.request_uri)
        headers.each { |key, value| request[key] = value }

        response = http.request(request)

        case response.code.to_i
        when 200..299
          data = JSON.parse(response.body.to_s)
          raise APIError, "Invalid response data" unless data.is_a?(Hash) && data["data"].is_a?(Hash)

          data
        when 429
          raise RateLimitError, "Rate limit exceeded"
        when 401, 403
          raise AuthenticationError, "Authentication failed: #{response.code}"
        else
          raise APIError, "API request failed: #{response.code}"
        end
      rescue JSON::ParserError
        raise APIError, "Invalid JSON response"
      rescue Timeout::Error
        raise APIError, "Request timeout"
      rescue SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => e
        raise APIError, "Request failed: #{e.class}"
      end
    end

    class APIError < StandardError; end
    class RateLimitError < APIError; end
    class AuthenticationError < APIError; end
  end
end
