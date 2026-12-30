# frozen_string_literal: true

module ThreatIntelligence
  # Owns provider clients, caches, local feed snapshots and worker pools. Close after use.
  class Service
    def initialize(config: ThreatIntelligence.config, registry: nil)
      @config = config.validate!
      @blocked = HostList.new(config.blocklist)
      @allowed = HostList.new(config.allowlist)
      if config.provider_concurrency > 1
        @executor = Concurrent::FixedThreadPool.new(config.provider_concurrency,
          max_queue: config.provider_queue_size, fallback_policy: :abort)
      end
      @registry = registry || Registry.new
      unless registry
        Clients::Feed::TYPES.each do |name, types|
          next unless config.provider_options.dig(name, :enabled)

          @registry.register(name, types: types, client: Clients::Feed.new(config: config, provider: name))
        end
      end
      @reload_lock = Mutex.new
      snapshot = if config.storage == :sqlite_readonly
        SQLiteFeed.new(config.database_path.to_s, [], read_only: true, max_age: config.max_age)
      elsif config.storage == :sqlite
        SQLiteFeed.new(config.database_path.to_s, config.local_feeds, checksums: config.feed_checksums, max_age: config.max_age, public_key: config.feed_public_key, memory_limit: config.import_memory_limit)
      else
        LocalFeed.new(config.local_feeds, checksums: config.feed_checksums, max_age: config.max_age, public_key: config.feed_public_key, memory_limit: config.import_memory_limit)
      end
      @local_feed = Concurrent::AtomicReference.new(snapshot)
      @engine = ScoringEngine.new(config)
      @vt = Clients::VirusTotal.new(config: config)
      @domain_checker = Checkers::DomainReputation.new(vt_client: @vt, config: config)
      @abuse = Clients::AbuseIPDB.new(config: config)
      @ip_checker = Checkers::IPReputation.new(vt_client: @vt, abuse_client: @abuse)
      @url_classifier = URLClassifier.new(config: config)
    end

    # Run one analysis under the configured deadline. Records optional audit and history entries.
    # @return [Result]
    def analyze(target)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      result = finalize(dispatch(target, Deadline.new(@config.analysis_timeout)))
      @config.audit_log&.record(result)
      @config.history&.record(target, result)
      result
    ensure
      record_duration(started) if @config.observer
    end

    # Replace all indicators atomically from a nonempty list of trusted files.
    # @return [Integer] number of distinct indicators
    def reload_local_feeds!(paths = @config.local_feeds)
      raise ArgumentError, "Expected local feed files" unless paths.is_a?(Array) && !paths.empty?

      @reload_lock.synchronize do
        current = @local_feed.get
        return current.replace(paths) if current.is_a?(SQLiteFeed)

        snapshot = LocalFeed.new(paths, checksums: @config.feed_checksums, max_age: @config.max_age, public_key: @config.feed_public_key, memory_limit: @config.import_memory_limit)
        @local_feed.set(snapshot)
        snapshot.size
      end
    end

    # Remove source-specific records before adding records in one SQLite transaction.
    # @return [Integer] number of changed database rows
    def update_local_feeds!(add: [], remove: [])
      @reload_lock.synchronize do
        store = @local_feed.get
        raise ArgumentError, "Incremental imports require SQLite" unless store.is_a?(SQLiteFeed)

        store.update(add: add, remove: remove)
      end
    end

    # Wait for workers and release owned resources. Callers retain ownership of the history and audit log.
    def close
      @executor&.shutdown
      @executor&.wait_for_termination
      @local_feed.get.close if @local_feed.get.respond_to?(:close)
      @registry.close
      @vt.close
      @abuse.close
    end

    def finalize(data)
      return Result.new(data.merge(status: "failed")) if data[:error]

      sources = data.slice(:virustotal, :abuseipdb).reject { |_, evidence| evidence.empty? }
      sources.merge!(data.delete(:additional) || {})
      sources.transform_values! { |entry| Evidence.sanitize(entry, @config.max_response_bytes) }
      skipped = sources.empty?
      type = [:url, :ip, :domain, :hash, :asn].find { |key| data.key?(key) }
      candidate = data.delete(:local_value) || data[type]
      local = @local_feed.get.lookup(type, candidate) unless data[:policy]
      sources[:local_feed] = local if local
      reputation = data[:reputation].merge(@engine.evaluate_for(type, sources))
      statuses = reputation.fetch(:provider_statuses)
      sources.each do |name, evidence|
        sources[name] = evidence.merge(status: statuses.fetch(name))
        data[name] = sources[name] if [:virustotal, :abuseipdb].include?(name)
      end
      if skipped
        statuses[:virustotal] = "skipped"
        statuses[:abuseipdb] = "skipped" if type == :ip
        @registry.names_for(type).each { |name| statuses[name] = "skipped" } if @registry.respond_to?(:names_for)
      end
      if data[:policy]
        score = data[:policy] == "block" ? 0 : 100
        reputation[:explanation] = [{ policy: data[:policy], reputation: score }]
        reputation.merge!(Reputation.summarize(score), risk_score: 100 - score, reasons: ["Local policy"], status: "success")
      end
      data[:domain_reputation] = finalize(data[:domain_reputation]) if data[:domain_reputation]
      result = Result.new(data.merge(reputation: reputation, providers: sources, status: reputation[:status]))
      result[:rule_matches] = @config.rules.matches(result) if @config.rules
      result
    end

    def dispatch(target, deadline)
      target = target.to_s
      return { error: "Invalid input" } unless target.valid_encoding? && target.encoding.ascii_compatible?

      target = target.strip
      return { error: "Invalid input" } if target.bytesize > @config.max_input_bytes || target.match?(/[[:cntrl:]]/)
      return url_result(target, deadline) if target.match?(%r{\Ahttps?://}i)
      if target.match?(/\A(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\z/i)
        return indicator(:hash, target.downcase, deadline)
      end
      if target.match?(/\AAS[1-9]\d{0,9}\z/i) && target[2..].to_i <= 4_294_967_295
        return indicator(:asn, target[2..].to_s, deadline)
      end
      if target.match?(/\A[^@\s\/]{1,64}@[^@\s\/]+\z/)
        domain = Target.normalize(target.split("@").last)
        return { error: "Invalid sender domain" } unless Target.domain?(domain)

        return dispatch(domain, deadline).merge(indicator_type: "sender_domain")
      end
      target = Target.ip(target)&.to_s || Target.normalize(target)
      return listed(target) if listed?(target)
      if Target.ip(target) || Target.domain?(target)
        target = target.downcase
        if @config.offline || Target.private_host?(target, @config)
          key = Target.ip(target) ? :ip : :domain
          data = { key => target, is_private: Target.private_host?(target, @config), reputation: Reputation.summarize }
          data[:classification] = @url_classifier.classify("https://#{target}") if key == :domain
          return data
        end
      end
      if Target.ip(target)
        evidence = collect(:ip, target, deadline, virustotal: -> { @vt.analyze_ip(target) }, abuseipdb: -> { @abuse.check_ip(target) })
        return @ip_checker.check(target, vt: evidence.delete(:virustotal), abuse: evidence.delete(:abuseipdb)).merge(additional: evidence)
      end
      if Target.domain?(target)
        evidence = collect(:domain, target, deadline, virustotal: -> { @vt.analyze_domain(target) })
        return @domain_checker.check(target, deadline: deadline, vt: evidence.delete(:virustotal)).merge(additional: evidence)
      end

      { error: "Unable to determine target type" }
    end

    # Validate a URL before dispatching an analysis.
    def analyze_url(url)
      return Result.new(error: "Invalid HTTP(S) URL", status: "failed") unless url.to_s.valid_encoding? && url.to_s.match?(%r{\Ahttps?://}i)

      analyze(url)
    end

    def url_result(url, deadline)
      uri = Target.url(url)
      return { error: "Invalid HTTP(S) URL" } unless uri

      address = Target.ip(uri.hostname.to_s)
      host = address&.to_s || uri.hostname.to_s.downcase
      visible = @config.privacy.display_url(uri)
      redacted = visible != uri.to_s
      return listed(host).merge(url: visible, url_redacted: redacted) if listed?(host)
      local = @config.offline || Target.private_host?(host, @config)
      uri.fragment = nil
      skip = local || !@config.privacy.permits_url?(uri)
      evidence = skip ? Hash.new : collect(:url, uri.to_s, deadline, virustotal: -> { @vt.analyze_url(uri.to_s) })
      vt = evidence.delete(:virustotal) || {}
      {
        url: visible, url_redacted: redacted,
        local_value: Target.redact(uri),
        additional: evidence,
        timestamp: Time.now.iso8601,
        classification: @url_classifier.classify(url),
        reputation: Reputation.summarize(vt[:reputation_score]),
        domain_reputation: local || address ? nil : dispatch(host, deadline),
        virustotal: vt,
      }
    end

    def indicator(type, value, deadline)
      result = { type => value, reputation: Hash.new, timestamp: Time.now.iso8601 }
      return result if @config.offline

      evidence = collect(type, value, deadline, virustotal: -> { @vt.indicator(type, value) })
      result.merge(virustotal: evidence.delete(:virustotal), additional: evidence)
    end

    def listed?(host)
      @blocked.include?(host) || @allowed.include?(host)
    end

    def listed(host)
      blocked = @blocked.include?(host)
      { (Target.ip(host) ? :ip : :domain) => host, policy: blocked ? "block" : "allow", reputation: {} }
    end

    private :dispatch, :finalize, :listed?, :listed, :indicator, :url_result

    # Collect ordered results in memory.
    # @return [Array<Result>]
    def bulk_analyze(targets, max_concurrency: 5)
      each_result(targets, max_concurrency: max_concurrency).to_a
    end

    # Yield independent results in input order using bounded batches.
    # @param max_concurrency [Integer] worker count from 1 to 64
    # @yieldparam result [Result] one result per input, including failed rows
    def each_result(targets, max_concurrency: 5)
      return enum_for(:each_result, targets, max_concurrency: max_concurrency) unless block_given?

      unless max_concurrency.is_a?(Integer) && (1..64).cover?(max_concurrency)
        raise ArgumentError, "Expected concurrency between 1 and 64"
      end

      pool = Concurrent::FixedThreadPool.new(max_concurrency)
      targets.each_slice(max_concurrency) do |batch|
        tasks = batch.uniq.to_h do |value|
          [value, Concurrent::Promise.execute(executor: pool) { analyze(value) }]
        end
        batch.each do |value|
          result = worker_result(tasks.fetch(value))
          yield copy_result(result)
        end
      end
    ensure
      pool&.shutdown
      pool&.wait_for_termination
    end

    private

    def record_duration(started)
      @config.observer.call({ event: :analysis, provider: :service,
        seconds: Process.clock_gettime(Process::CLOCK_MONOTONIC) - started,
        queue_size: @executor&.queue_length || 0, active_workers: @executor&.active_count || 0 })
    rescue StandardError
      ThreatIntelligence.logger.warn("Observer failed")
    end

    def collect(type, value, deadline, **jobs)
      @registry.names_for(type).each do |name|
        if @config.provider_options.dig(name, :enabled) == false
          jobs[name] = -> { { status: "disabled" } }
          next
        end

        jobs[name] = -> { @registry.lookup(name, type, value) }
      end
      if type == :url
        uri = URI(value)
        jobs.each_key do |name|
          next if @config.privacy.permits_url?(uri, @config.provider_options.fetch(name, Hash.new))

          jobs[name] = -> { { status: "skipped" } }
        end
      end
      return jobs.transform_values { |job| deadline.call(&job) } unless @executor

      tasks = jobs.transform_values { |job| schedule(job, deadline) }
      tasks.transform_values do |task|
        next({ error: "Analysis deadline exceeded", error_type: "DeadlineExceeded" }) unless task

        deadline.call { task.wait } unless task.complete?
        if task.fulfilled?
          task.value
        elsif task.rejected?
          { error: "Provider unavailable", error_type: "ProviderUnavailable" }
        else
          { error: "Analysis deadline exceeded", error_type: "DeadlineExceeded" }
        end
      end
    end

    def schedule(job, deadline)
      return if deadline.expired?

      Concurrent::Future.execute(executor: @executor) { deadline.call(&job) }
    rescue Concurrent::RejectedExecutionError
      raise unless @executor.running?

      sleep(0.001)
      retry
    end

    def worker_result(task)
      task.value!
    rescue StandardError
      Result.new(status: "failed", error: "Analysis failed", error_type: "WorkerError")
    end

    def copy_result(value)
      case value
      when Hash
        value.dup.transform_values! { |item| copy_result(item) }
      when Array
        value.map { |item| copy_result(item) }
      when String
        value.dup
      else
        value
      end
    end
  end
end
