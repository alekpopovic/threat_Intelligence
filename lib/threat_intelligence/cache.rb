# frozen_string_literal: true

module ThreatIntelligence
  class Cache
    def initialize(config: ThreatIntelligence.config)
      @ttl = config.cache_ttl
      @mutex = Mutex.new
      @memory = {}
      @store = config.cache_store
      @disabled = @store == :null || config.offline
      return if @disabled || @store || config.redis_url.to_s.empty?

      @redis = Redis.new(url: config.redis_url)
    end

    def get(key)
      return if @disabled
      return @store.read(key) if external?

      if @redis
        value = @redis.get(key)
        return JSON.parse(value, symbolize_names: true) if value
      end
      @mutex.synchronize do
        expires_at, value = @memory[key]
        return unless value
        return JSON.parse(value, symbolize_names: true) if expires_at > now

        @memory.delete(key)
        nil
      end
    rescue StandardError => e
      ThreatIntelligence.logger.warn("Cache read failed: #{e.class}")
      nil
    end

    def set(key, value, ttl: @ttl)
      return if @disabled || ttl <= 0
      return @store.write(key, value, expires_in: ttl) if external?
      return @redis.setex(key, ttl, value.to_json) if @redis

      @mutex.synchronize do
        @memory.shift if @memory.size >= 1024
        @memory[key] = [now + ttl, value.to_json]
      end
    rescue StandardError => e
      ThreatIntelligence.logger.warn("Cache write failed: #{e.class}")
    end

    def delete(key)
      return if @disabled
      return @store.delete(key) if external?
      return @redis.del(key) if @redis

      @mutex.synchronize { @memory.delete(key) }
    end

    def close
      @redis&.close
    end

    private

    def external?
      @store && @store != :memory
    end

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
