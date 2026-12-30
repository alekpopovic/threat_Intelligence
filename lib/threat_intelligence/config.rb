# frozen_string_literal: true

module ThreatIntelligence
  # Supply settings before creating a service. Use offline mode to suppress remote lookups.
  class Config
    attr_accessor :bulk_cache_size, :scoring_version, :signal_model, :expanded_warnings, :rules
    attr_accessor :activity, :calibration_by_type, :calibration, :history, :audit_log
    attr_accessor :cache_generation, :postgres_pool_size
    attr_accessor :import_memory_limit
    attr_accessor :feed_public_key
    attr_accessor :feed_checksums, :conflict_threshold
    attr_accessor :offline, :internal_suffixes, :max_input_bytes, :max_response_bytes, :retries,
      :provider_options, :allowlist, :blocklist, :thresholds, :min_sources, :max_age,
      :brands, :signal_weights, :cache_store, :observer, :distributed
    attr_accessor :virustotal_api_key,
      :abuseipdb_api_key,
      :urlscan_api_key,
      :shodan_api_key,
      :redis_url,
      :redis_namespace,
      :cache_ttl,
      :cache_capacity,
      :local_feeds,
      :storage,
      :database_url,
      :database_path,
      :timeout,
      :analysis_timeout,
      :evidence_half_life,
      :provider_concurrency,
      :provider_queue_size,
      :rate_limit_per_minute,
      :log_level

    def initialize
      @bulk_cache_size = 0
      @scoring_version = "1.3"
      @conflict_threshold = 50
      @expanded_warnings = false
      @calibration_by_type = {}
      @offline = false
      @local_feeds = []
      @feed_checksums = {}
      @storage = :memory
      @provider_concurrency = 1
      @provider_queue_size = 128
      @privacy = Privacy.new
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
      self.scoring_profile = :balanced
      @max_age = 30 * 86_400
      @virustotal_api_key = ENV["VIRUSTOTAL_API_KEY"]
      @abuseipdb_api_key = ENV["ABUSEIPDB_API_KEY"]
      @urlscan_api_key = ENV["URLSCAN_API_KEY"]
      @shodan_api_key = ENV["SHODAN_API_KEY"]
      @redis_namespace = ENV.fetch("TI_REDIS_NAMESPACE", "threat_intelligence")
      @redis_url = ENV["REDIS_URL"]
      @cache_capacity = 1024
      @cache_ttl = 3600 # 1 hour
      @cache_generation = 0
      @postgres_pool_size = 5
      @timeout = 10
      @rate_limit_per_minute = 60
      @log_level = Logger::INFO
    end

    # Named scoring presets.
    PROFILES = {
      balanced: [1, [20, 50, 80].freeze].freeze,
      strict: [2, [30, 60, 90].freeze].freeze,
      conservative: [2, [10, 40, 80].freeze].freeze,
    }.freeze

    attr_reader :scoring_profile

    # Selecting a named preset resets minimum sources and thresholds. Use custom to retain current values.
    def scoring_profile=(name)
      unless name == :custom
        minimum, thresholds = PROFILES.fetch(name) { raise ArgumentError, "Invalid scoring profile" }
        @thresholds = thresholds.dup
        @min_sources = minimum
      end
      @scoring_profile = name
    end

    # Copy privacy settings, provider option maps and feed checksums.
    def initialize_copy(original)
      super
      @calibration_by_type = original.calibration_by_type.dup
      @privacy = original.privacy.dup
      @provider_options = original.provider_options.transform_values(&:dup)
      @feed_checksums = original.feed_checksums.dup
    end

    # Isolate validated settings while retaining caller-owned adapters.
    def snapshot
      copy = validate!.dup
      copy.instance_variables.each do |key|
        next if [:@activity, :@observer, :@cache_store, :@history, :@audit_log].include?(key)

        copy.instance_variable_set(key, immutable_setting(copy.instance_variable_get(key)))
      end
      copy.privacy.freeze
      copy.freeze
    end

    # Redact web input and disable request-triggered SQLite imports.
    def web
      copy = dup
      copy.redact_paths = true
      copy.share_query = copy.share_path = false
      copy.analysis_timeout ||= 10
      if copy.storage == :sqlite
        copy.storage = :sqlite_readonly
        copy.local_feeds = []
      end
      copy
    end

    # Read or configure the shared privacy settings.
    # @yieldparam privacy [Privacy] URL sharing and display policy
    def privacy
      yield @privacy if block_given?
      @privacy
    end

    [:share_query, :share_path, :redact_paths].each do |key|
      define_method(key) { @privacy.public_send(key) }
      define_method("#{key}=") { |value| @privacy.public_send("#{key}=", value) }
    end

    def enabled?(name)
      options = provider_options.fetch(name, Hash.new)
      return false if options[:enabled] == false

      key = case name
      when :virustotal then virustotal_api_key
      when :abuseipdb then abuseipdb_api_key
      else options[:key] if options[:enabled]
      end
      !key.to_s.strip.empty?
    end

    # Display offline status without printing secrets.
    def inspect
      "#<ThreatIntelligence::Config offline=#{offline}>"
    end

    # Return the allowlisted subset of settings used for diagnostic exports.
    def diagnostics
      { offline: offline, scoring_profile: scoring_profile.to_s, storage: storage.to_s,
        provider_concurrency: provider_concurrency, redis_configured: !redis_url.nil? }
    end

    # Write only diagnostic settings to YAML.
    def encode_with(coder)
      coder.tag = nil
      coder.map = diagnostics.transform_keys(&:to_s)
    end

    # Serialize only the diagnostic allowlist.
    def to_json(*args)
      diagnostics.to_json(args.first)
    end

    # Build a versioned namespace for cached provider responses.
    def cache_prefix
      prefix = "#{redis_namespace}:v4:"
      cache_generation.zero? ? prefix : "#{prefix}g#{cache_generation}:"
    end

    # Validate limits and integrations before opening clients.
    # @raise [ArgumentError] for invalid settings
    def validate!
      raise ArgumentError unless bulk_cache_size.is_a?(Integer) && bulk_cache_size.between?(0, 10_000)
      raise ArgumentError unless %w[1.3 2.0].include?(scoring_version)
      raise ArgumentError if signal_model && !signal_model.is_a?(SignalModel)
      raise ArgumentError if rules && !rules.is_a?(Rules)
      raise ArgumentError if activity && !activity.is_a?(Activity)
      raise ArgumentError if audit_log && !audit_log.is_a?(AuditLog)
      raise ArgumentError if history && !history.is_a?(History)
      unless calibration_by_type.is_a?(Hash) && calibration_by_type.all? { |k, model| [:ip, :domain, :hash, :asn, :url].include?(k) && model.is_a?(Calibration) }
        raise ArgumentError, "Invalid calibration models"
      end
      raise ArgumentError if calibration && !calibration.is_a?(Calibration)
      if import_memory_limit && !(import_memory_limit.is_a?(Integer) && import_memory_limit.positive?)
        raise ArgumentError, "Invalid import memory limit"
      end
      FeedReader.verifier(feed_public_key) if feed_public_key
      unless feed_checksums.is_a?(Hash) && feed_checksums.all? { |path, sum| path.is_a?(String) && sum.is_a?(String) && sum.match?(/\A[a-f0-9]{64}\z/) }
        raise ArgumentError, "Invalid feed checksums"
      end
      unless conflict_threshold.is_a?(Integer) && conflict_threshold.between?(1, 50)
        raise ArgumentError, "Invalid conflict threshold"
      end
      unless redis_namespace.is_a?(String) && redis_namespace.match?(/\A[a-zA-Z0-9_-]{1,64}\z/)
        raise ArgumentError, "Invalid Redis namespace"
      end
      raise ArgumentError unless cache_generation.is_a?(Integer) && cache_generation.between?(0, 2_147_483_647)
      raise ArgumentError unless postgres_pool_size.is_a?(Integer) && postgres_pool_size.between?(1, 64)

      raise ArgumentError, "Invalid storage" unless [:memory, :sqlite, :sqlite_readonly, :postgresql].include?(storage)
      if storage == :postgresql
        raise ArgumentError, "PostgreSQL requires online mode and explicit imports" if offline || local_feeds != []
        validate_endpoint(database_url, %w[postgres postgresql])
      end
      if [:sqlite, :sqlite_readonly].include?(storage) && !(database_path.is_a?(String) && !database_path.strip.empty?)
        raise ArgumentError, "SQLite requires database_path"
      end
      raise ArgumentError, "Invalid provider queue size" unless provider_queue_size.is_a?(Integer) && provider_queue_size.positive?
      unless evidence_half_life.nil? || (evidence_half_life.is_a?(Integer) && evidence_half_life.positive?)
        raise ArgumentError, "Invalid half-life"
      end
      raise ArgumentError, "Invalid local feeds" unless local_feeds.is_a?(Array) && local_feeds.all? { |path| path.is_a?(String) && !path.empty? }
      raise ArgumentError, "Read-only indexes cannot import files" if storage == :sqlite_readonly && !local_feeds.empty?
      raise ArgumentError, "Invalid provider concurrency" unless provider_concurrency.is_a?(Integer) && (1..32).cover?(provider_concurrency)
      [cache_capacity, cache_ttl, rate_limit_per_minute, max_input_bytes, max_response_bytes, min_sources, max_age].each do |n|
        raise ArgumentError, "Expected positive integer" unless n.is_a?(Integer) && n.positive?
      end
      raise ArgumentError, "Invalid timeout" unless timeout.is_a?(Numeric) && timeout.real? && timeout.finite? && timeout.positive?
      unless analysis_timeout.nil? || (analysis_timeout.is_a?(Numeric) && analysis_timeout.real? && analysis_timeout.finite? && analysis_timeout.positive?)
        raise ArgumentError, "Invalid analysis timeout"
      end
      raise ArgumentError, "Invalid retries" unless retries.is_a?(Integer) && (0..5).cover?(retries)
      raise ArgumentError, "Invalid mode" unless [offline, expanded_warnings, distributed, share_query, share_path, redact_paths].all? { |v| [true, false].include?(v) }
      raise ArgumentError, "Invalid thresholds" unless thresholds.is_a?(Array) && thresholds.size == 3 &&
        thresholds.all? { |n| n.is_a?(Integer) && (1..99).cover?(n) } && thresholds.uniq.sort == thresholds
      validate_endpoint(redis_url, %w[redis rediss unix]) if redis_url
      unless [:memory, :null, nil].include?(cache_store) || [:read, :write, :delete].all? { |m| cache_store.respond_to?(m) }
        raise ArgumentError, "Invalid cache store"
      end
      raise ArgumentError, "Invalid observer" if observer && !observer.respond_to?(:call)
      raise ArgumentError, "Invalid log level" unless (0..5).include?(log_level)
      [internal_suffixes, allowlist, blocklist, brands].each do |items|
        unless items.is_a?(Array) && items.all? { |v| v.is_a?(String) && !v.strip.empty? && v.bytesize <= 253 }
          raise ArgumentError, "Invalid policy list"
        end
      end
      unless signal_weights.is_a?(Hash) && signal_weights.values.all? { |n| n.is_a?(Integer) && (0..100).cover?(n) }
        raise ArgumentError, "Invalid signal weights"
      end
      [virustotal_api_key, abuseipdb_api_key, urlscan_api_key, shodan_api_key].each { |value| validate_key(value) }
      raise ArgumentError, "Redis required" if distributed && !redis_url
      raise ArgumentError, "Invalid provider options" unless provider_options.is_a?(Hash)
      provider_options.each do |name, options|
        raise ArgumentError, "Invalid provider" unless name.is_a?(Symbol) && options.is_a?(Hash)
        raise ArgumentError, "Invalid limit" unless options.fetch(:limit, 1).is_a?(Integer)
        if options.key?(:source_group) && !options[:source_group].to_s.match?(/\A[a-z0-9_-]{1,64}\z/i)
          raise ArgumentError, "Invalid source group"
        end
        rates = options.fetch(:reliability_by_type, Hash.new)
        unless rates.is_a?(Hash) && rates.all? { |type, r| [:ip, :domain, :url, :hash, :asn].include?(type) && r.is_a?(Numeric) && r.real? && r.between?(0.000001, 1) }
          raise ArgumentError, "Invalid type reliability"
        end
        reliability = options.fetch(:reliability, 1)
        unless reliability.is_a?(Numeric) && reliability.real? && reliability.between?(0.000001, 1)
          raise ArgumentError, "Invalid provider reliability"
        end
        negative = options.fetch(:negative_cache_ttl, 0)
        raise ArgumentError, "Invalid negative cache TTL" unless negative.is_a?(Integer) && negative >= 0

        ttl = options.fetch(:cache_ttl, cache_ttl)
        raise ArgumentError, "Invalid cache TTL" unless ttl.is_a?(Integer) && ttl.positive?
        raise ArgumentError, "Invalid provider status" unless [true, false].include?(options.fetch(:enabled, false))

        [:share_query, :share_path].each do |key|
          raise ArgumentError, "Invalid provider privacy" unless [true, false].include?(options.fetch(key, true))
        end
        validate_key(options[:key])
        validate_endpoint(options[:endpoint], ["https"]) if name == :misp && options[:enabled]
        [:weight, :timeout, :limit].each do |key|
          n = options.fetch(key, 1)
          raise ArgumentError, "Invalid provider #{key}" unless n.is_a?(Numeric) && n.real? && n.finite? && n.positive?
        end
      end
      self
    end

    private

    def immutable_setting(value)
      case value
      when Hash then value.transform_values { |item| immutable_setting(item) }.freeze
      when Array then value.map { |item| immutable_setting(item) }.freeze
      when String then value.dup.freeze
      else value
      end
    end

    def validate_key(value)
      return if value.nil? || (value.is_a?(String) && !value.match?(/[[:cntrl:]]/))

      raise ArgumentError, "Invalid API key"
    end

    def validate_endpoint(value, schemes)
      uri = URI.parse(value.to_s)
      valid = schemes.include?(uri.scheme) && (uri.scheme == "unix" ? uri.path.to_s.start_with?("/") : uri.hostname)
      valid = false if uri.scheme == "https" && (uri.userinfo || uri.fragment || uri.query)
      raise ArgumentError, "Invalid endpoint" unless valid
    rescue URI::Error
      raise ArgumentError, "Invalid endpoint"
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

    # Logger used for library diagnostics.
    def logger
      @logger ||= Logger.new($stderr).tap do |log|
        log.level = config.log_level
      end
    end
  end
end
