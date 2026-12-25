# frozen_string_literal: true

module ThreatIntelligence
  class Cache
    def initialize(config: ThreatIntelligence.config)
      @config = config.validate!
      return if @config.redis_url.to_s.strip.empty?

      @redis = Redis.new(url: @config.redis_url)
      @ttl = @config.cache_ttl
    rescue StandardError => e
      ThreatIntelligence.logger.warn("Redis connection failed: #{e.class}. Operating without cache.")
      @redis = nil
    end

    def get(key)
      return unless @redis

      value = @redis.get(key)
      JSON.parse(value, symbolize_names: true) if value
    rescue StandardError => e
      ThreatIntelligence.logger.error("Cache get error: #{e.class}")
      nil
    end

    def set(key, value)
      return unless @redis

      @redis.setex(key, @ttl, value.to_json)
    rescue StandardError => e
      ThreatIntelligence.logger.error("Cache set error: #{e.class}")
    end

    def delete(key)
      return unless @redis

      @redis.del(key)
    rescue StandardError => e
      ThreatIntelligence.logger.error("Cache delete error: #{e.class}")
    end
  end
end
