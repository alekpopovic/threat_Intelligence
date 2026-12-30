# frozen_string_literal: true

module ThreatIntelligence
  # Track request quotas within one process.
  class RateLimiter
    def initialize(limit, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }, sleeper: Kernel)
      raise ArgumentError, "Expected a positive request limit" unless limit.is_a?(Integer) && limit.positive?

      @limit = limit
      @clock = clock
      @sleeper = sleeper
      @requests = Array.new
      @mutex = Mutex.new
    end

    # Wait for the next available request slot.
    def wait_if_needed
      loop do
        delay = @mutex.synchronize do
          now = @clock.call
          @requests.shift while @requests.first && @requests.first <= now - 60
          if @requests.size < @limit
            @requests << now
            return
          end
          @requests.first + 60 - now
        end
        @sleeper.sleep(delay)
      end
    end
  end
end

module ThreatIntelligence
  # Enforce a provider quota across processes using Redis.
  class DistributedLimiter
    # Redis time keeps the moving window consistent across application hosts.
    RESERVE = <<~LUA
      local ts = redis.call('TIME')
      local now = ts[1] * 1000 + math.floor(ts[2] / 1000)
      redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - 60000)
      if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[1]) then
        return tonumber(redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')[2]) + 60000 - now
      end
      redis.call('ZADD', KEYS[1], now, ARGV[2])
      redis.call('PEXPIRE', KEYS[1], 60000)
      return 0
    LUA

    def initialize(url, provider, limit, namespace: "threat_intelligence")
      @redis = Redis.new(url: url)
      @key = "#{namespace}:quota:#{provider}"
      @limit = limit
    end

    # Wait until Redis grants a request slot.
    def wait_if_needed
      loop do
        delay = @redis.eval(RESERVE, keys: [@key], argv: [@limit, SecureRandom.uuid])
        return if delay.zero?

        sleep(delay / 1000.0)
      end
    rescue Redis::BaseError
      raise Clients::CacheError, "Quota store unavailable"
    end

    # Disconnect from the quota store.
    def close
      @redis.close
    end
  end
end
