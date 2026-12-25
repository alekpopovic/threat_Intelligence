# frozen_string_literal: true

module ThreatIntelligence
  class Config
    attr_accessor :offline, :internal_suffixes, :max_input_bytes, :max_response_bytes, :retries,
      :provider_options, :allowlist, :blocklist, :thresholds, :min_sources, :max_age,
      :brands, :signal_weights, :cache_store, :observer, :distributed, :share_query
    attr_accessor :virustotal_api_key,
      :abuseipdb_api_key,
      :urlscan_api_key,
      :shodan_api_key,
      :redis_url,
      :cache_ttl,
      :timeout,
      :rate_limit_per_minute,
      :log_level

    def initialize
      @offline = false
      @share_query = false
      @distributed = false
      @internal_suffixes = %w[local localhost internal lan home corp localdomain home.arpa test invalid onion]
      @max_input_bytes = 4096
      @max_response_bytes = 2_000_000
      @retries = 1
      @provider_options = {}
      Clients::Feed::TYPES.each_key do |name|
        key = ENV["#{name.upcase}_API_KEY"]
        next if key.to_s.strip.empty?

        @provider_options[name] = { key: key, enabled: true }
      end
      @provider_options[:misp][:endpoint] = ENV["MISP_ENDPOINT"] if @provider_options[:misp]
      @allowlist = []
      @blocklist = []
      @brands = []
      @signal_weights = {}
      @thresholds = [20, 50, 80]
      @min_sources = 1
      @max_age = 30 * 86_400
      @virustotal_api_key = ENV["VIRUSTOTAL_API_KEY"]
      @abuseipdb_api_key = ENV["ABUSEIPDB_API_KEY"]
      @urlscan_api_key = ENV["URLSCAN_API_KEY"]
      @shodan_api_key = ENV["SHODAN_API_KEY"]
      @redis_url = ENV["REDIS_URL"]
      @cache_ttl = 3600 # 1 hour
      @timeout = 10
      @rate_limit_per_minute = 60
      @log_level = Logger::INFO
    end

    def inspect
      "#<ThreatIntelligence::Config offline=#{offline}>"
    end

    def validate!
      [cache_ttl, rate_limit_per_minute, max_input_bytes, max_response_bytes, min_sources, max_age].each do |n|
        raise ArgumentError, "Expected positive integer" unless n.is_a?(Integer) && n.positive?
      end
      raise ArgumentError, "Invalid timeout" unless timeout.is_a?(Numeric) && timeout.finite? && timeout.positive?
      raise ArgumentError, "Invalid retries" unless retries.is_a?(Integer) && (0..5).cover?(retries)
      raise ArgumentError, "Invalid mode" unless [offline, distributed, share_query].all? { |v| [true, false].include?(v) }
      raise ArgumentError, "Invalid thresholds" unless thresholds.is_a?(Array) && thresholds.size == 3 &&
        thresholds.all? { |n| n.is_a?(Integer) && (1..99).cover?(n) } && thresholds.uniq.sort == thresholds
      raise ArgumentError, "Invalid Redis URL" if redis_url && !redis_url.match?(%r{\Arediss?://})
      raise ArgumentError, "Redis required" if distributed && !redis_url
      provider_options.each_value do |options|
        [:weight, :timeout, :limit].each do |key|
          n = options.fetch(key, 1)
          raise ArgumentError, "Invalid provider #{key}" unless n.is_a?(Numeric) && n.finite? && n.positive?
        end
      end
      self
    end
  end

  class << self
    attr_writer :config

    def config
      @config ||= Config.new
    end

    def configure
      yield(config)
    end

    def logger
      @logger ||= Logger.new($stderr).tap do |log|
        log.level = config.log_level
      end
    end
  end
end
