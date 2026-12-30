# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    # Shared provider transport, cache and retry handling.
    class BaseAPI
      def initialize(config: ThreatIntelligence.config, provider: nil)
        @config = config.validate!
        @cache = Cache.new(config: config)
        @provider = provider || self.class.name.split("::").last.downcase.to_sym
        options = config.provider_options.fetch(@provider, Hash.new)
        @locks = Array.new(64) { Mutex.new }
        limit = options.fetch(:limit, config.rate_limit_per_minute)
        @rate_limiter = if config.distributed && !config.offline
          DistributedLimiter.new(config.redis_url.to_s, @provider, limit, namespace: config.redis_namespace)
        else
          RateLimiter.new(limit)
        end
        @ttl = options.fetch(:cache_ttl, config.cache_ttl)
        @negative_ttl = options.fetch(:negative_cache_ttl, @ttl)
        @timeout = options.fetch(:timeout, config.timeout)
        @pool = ConnectionPool.new(size: 5, timeout: @timeout) { {} }
        @recovery = Mutex.new
        @failures = Concurrent::AtomicFixnum.new
        @unavailable_until = Concurrent::AtomicReference.new(0)
      end

      # Show client identity without credentials.
      def inspect
        "#<#{self.class.name}>"
      end

      # Release connection pools and client resources.
      def close
        @cache.close
        @rate_limiter.close if @rate_limiter.respond_to?(:close)
        @pool.shutdown { |hosts| hosts.each_value { |http| http.finish if http.started? } }
      end

      private

      def fetch_with_cache(cache_key)
        return {} if @config.offline

        identity = case @provider
        when :virustotal then @config.virustotal_api_key
        when :abuseipdb then @config.abuseipdb_api_key
        end
        parts = ["verified", identity, cache_key]
        parts << @negative_ttl if @negative_ttl != @ttl
        cache_key = "#{@config.cache_prefix}#{Digest::SHA256.hexdigest(parts.to_json)}"
        @locks[cache_key.hash % @locks.size].synchronize do
          cached = @cache.get(cache_key)
          observe(cached.is_a?(Hash) ? :cache_hit : :cache_miss)
          return cached if cached.is_a?(Hash)

          result = yield
          ttl = result.delete(:cache_duration) || (result[:matched] == false ? @negative_ttl : @ttl)
          @cache.set(cache_key, result, ttl: ttl) unless result[:error]
          result
        end
      rescue APIError => e
        observe(:failure)
        { error: e.message, error_type: e.class.name.split("::").last }
      end

      def make_request(uri, headers = {})
        data = request_json(uri, headers)
        raise InvalidResponseError, "Invalid response data" unless data["data"].is_a?(Hash)

        identifier = data["data"]["id"]
        if @provider == :virustotal && data["data"].key?("id") && !(identifier.is_a?(String) && !identifier.empty?)
          raise InvalidResponseError, "Invalid indicator identifier"
        end
        if @provider == :virustotal && identifier && !uri.path.to_s.include?("/urls/")
          expected = uri.path.to_s.split("/").last
          aliases = data["data"]["attributes"]
          field = { 32 => "md5", 40 => "sha1" }[expected.size] if uri.path.to_s.include?("/files/")
          actual = field && aliases.is_a?(Hash) ? aliases[field] : identifier
          raise InvalidResponseError, "Unrelated indicator" unless actual == expected
        end
        data
      end

      def request_json(uri, headers = {}, body: nil)
        raise ConfigurationError, "Offline" if @config.offline
        until_time = @unavailable_until.get
        if until_time.positive?
          raise ProviderUnavailable, "Provider temporarily unavailable" if until_time > monotonic
          probe = @recovery.try_lock
          raise ProviderUnavailable, "Recovery probe in progress" unless probe
          raise ProviderUnavailable, "Provider temporarily unavailable" if @unavailable_until.get > monotonic
        end

        data = perform_request(uri, headers, body)
        @unavailable_until.compare_and_set(until_time, 0) if probe
        data
      ensure
        @recovery.unlock if probe
      end

      def perform_request(uri, headers, body)
        attempts = 0
        begin
          retry_after = nil
          @rate_limiter.wait_if_needed
          observe(:request, circuit_open: 0)
          started = monotonic
          begin
            code, retry_after, content = exchange(uri, headers, body)
          ensure
            observe(:response, seconds: monotonic - started)
          end
          observe(:rate_limited) if code == 429
          case code
          when 429 then raise RateLimitError, "Rate limit exceeded"
          when 401, 403 then raise AuthenticationError, "Authentication failed: #{code}"
          when 500..599 then raise TemporaryError, "Provider unavailable"
          when 200..299
            data = JSON.parse(content)
            raise InvalidResponseError, "Invalid response" unless data.is_a?(Hash)

            @failures.value = 0
            data
          else raise HTTPError, "API request failed: #{code}"
          end
        rescue TemporaryError, Timeout::Error, SocketError, SystemCallError, IOError => e
          delay = retry_delay(retry_after, attempts)
          if attempts < @config.retries && delay <= @timeout
            attempts += 1
            observe(:retry, delay: delay)
            sleep(delay)
            retry
          end
          if @failures.increment >= 3 || retry_after
            @unavailable_until.set(monotonic + [delay, 30].max)
            observe(:cooldown, circuit_open: 1)
          end
          raise if e.is_a?(RateLimitError)

          raise ProviderTimeout, "Provider timed out" if e.is_a?(Timeout::Error)
          raise ProviderUnavailable, "Provider unavailable" if e.is_a?(TemporaryError)

          raise NetworkError, "Network request failed"
        end
      rescue JSON::ParserError
        raise InvalidResponseError, "Invalid JSON response"
      rescue OpenSSL::SSL::SSLError, Net::HTTPBadResponse
        raise NetworkError, "Invalid transport response"
      end

      def observe(event, **data)
        @config.observer&.call(data.merge(event: event, provider: @provider))
      rescue StandardError
        ThreatIntelligence.logger.warn("Observer failed")
      end

      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def retry_delay(header, attempts)
        return 0.1 * (2**attempts) * (0.5 + rand * 0.5) unless header
        return header.to_i if header.match?(/\A\d+\z/)

        [Time.httpdate(header) - Time.now, 0].max
      rescue ArgumentError
        1
      end

      def exchange(uri, headers, body)
        raise ConfigurationError, "HTTPS required" unless uri.is_a?(URI::HTTPS) && !uri.userinfo

        request = (body ? Net::HTTP::Post : Net::HTTP::Get).new(uri.request_uri, headers)
        request.body = body if body
        @pool.with do |hosts|
          key = [uri.hostname, uri.port]
          http = hosts[key] ||= connection(uri)
          content = +""
          response = http.request(request) do |res|
            res.read_body do |chunk|
              raise InvalidResponseError, "Response too large" if content.bytesize + chunk.bytesize > @config.max_response_bytes

              content << chunk
            end
          end
          completed = true
          [response.code.to_i, response["retry-after"], content]
        ensure
          # Interrupted reads must never return a half-read connection to the pool.
          unless completed
            hosts.delete(key)
            http.finish if http&.started?
          end
        end
      end

      def connection(uri)
        http = Net::HTTP.new(uri.hostname.to_s, uri.port)
        http.use_ssl = true
        http.max_retries = 0
        http.open_timeout = http.read_timeout = http.write_timeout = @timeout
        http.start
        http
      end
    end

    # Base error for provider failures.
    class APIError < StandardError; end
    # Provider request exceeded its time budget.
    class ProviderTimeout < APIError; end
    # Transport failure while contacting a provider.
    class NetworkError < APIError; end
    # Provider data did not satisfy the expected contract.
    class InvalidResponseError < APIError; end
    # Client could not reach an available provider.
    class ProviderUnavailable < APIError; end
    # Unexpected HTTP status.
    class HTTPError < APIError; end
    # Provider cache operation failed.
    class CacheError < APIError; end
    # Client settings could not be used.
    class ConfigurationError < APIError; end
    # Transient failure eligible for retry.
    class TemporaryError < APIError; end
    # Provider quota exhausted.
    class RateLimitError < TemporaryError; end
    # Provider credentials were rejected.
    class AuthenticationError < APIError; end
  end
end
