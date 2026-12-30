# frozen_string_literal: true

module ThreatIntelligence
  # Load and validate file settings before processing command flags.
  module CLISettings
    # Configuration keys accepted from local settings files.
    KEYS = %w[bulk_cache_size scoring_version expanded_warnings offline share_query share_path redact_paths provider_concurrency analysis_timeout
              local_feeds import_memory_limit feed_checksums blocklist allowlist brands redis_namespace evidence_half_life provider_queue_size].freeze

    private

    def open_history(path)
      History.new(path, key: ENV["TI_HISTORY_KEY"].to_s)
    rescue LoadError
      raise ArgumentError, "History requires sqlite3"
    end

    def show_history(args)
      trend = args.pop if args.last == "--trend"
      target, option, path = args.values_at(0, 1, 2)
      raise ArgumentError unless args.size == 3 && target && path && option == "--history" && File.file?(path)

      history = open_history(path)
      puts JSON.generate(trend ? history.trend(target) : history.entries(target))
    ensure
      history&.close
    end

    def completion(args)
      raise ArgumentError unless args.size == 1

      commands = %w[help version check bulk providers config doctor feeds cache benchmark completion correlate compare history]
      flags = usage.scan(/--[a-z-]+/).uniq
      words = (commands + flags).join(" ")
      case args.first
      when "bash" then puts "complete -W '#{words}' threat_intelligence"
      when "zsh" then puts "compdef '_values command #{words.gsub("--", "\\\\-\\\\-")}' threat_intelligence"
      when "fish"
        puts "complete -c threat_intelligence -f -a '#{commands.join(" ")}'"
        flags.each { |flag| puts "complete -c threat_intelligence -l #{flag.to_s.delete_prefix("--")}" }
      else raise ArgumentError
      end
    end

    def load_settings(config, args)
      env_index = args.index("--environment")
      if env_index
        environment = args.slice!(env_index, 2)&.last
        raise ArgumentError if !environment || environment == "--environment" || !args.include?("--config")
      end
      index = args.index("--config")
      return unless index

      path = args.slice!(index, 2)&.last
      raise ArgumentError if !path || path == "--config"

      data = YAML.safe_load_file(path, aliases: false)
      raise ArgumentError unless data.is_a?(Hash)

      environments = data.delete("environments") { Hash.new }
      raise ArgumentError unless environments.is_a?(Hash)

      [data, *environments.values].each do |settings|
        raise ArgumentError unless settings.is_a?(Hash) && (settings.keys - KEYS - ["profile"]).empty?
      end
      if environment
        overrides = environments.fetch(environment) { raise ArgumentError, "Unknown environment" }
        data.merge!(overrides)
      end

      config.scoring_profile = data.delete("profile").to_s.to_sym if data.key?("profile")
      data.each { |key, value| config.public_send("#{key}=", value) }
      config.validate!
    end

    def init_settings(args)
      interactive = args.delete("--interactive")
      raise ArgumentError if args.size > 2
      settings = { "offline" => true, "redact_paths" => true, "profile" => "balanced", "local_feeds" => Array.new }
      if interactive
        %w[offline redact_paths].each do |option|
          $stderr.print("#{option} [Y/n] ")
          answer = $stdin.gets&.strip&.downcase
          raise ArgumentError unless ["", "y", "yes", "n", "no"].include?(answer)
          settings[option] = !%w[n no].include?(answer)
        end
        $stderr.print("profile [balanced/strict/conservative] ")
        profile = $stdin.gets&.strip
        raise ArgumentError unless profile && (profile.empty? || Config::PROFILES.key?(profile.to_sym))
        settings["profile"] = profile unless profile.empty?
      end

      path = args[1] || "threat_intelligence.yml"
      File.open(path, "wx", 0o600) do |io|
        io.write(YAML.dump(settings))
      end
      puts JSON.generate(created: path)
    end

    def manage_feeds(args, config)
      action = args.shift
      if %w[update verify status rollback prune].include?(action.to_s)
        manager = FeedManager.new(args.shift || raise(ArgumentError), config: config)
        result = case action
        when "update"
          preview = args.delete("--dry-run")
          manager.update(args, dry_run: !!preview)
        when "rollback"
          raise ArgumentError unless args.size == 1

          manager.rollback(args.fetch(0))
        else
          raise ArgumentError unless args.empty?

          action == "prune" ? manager.prune : manager.status
        end
        return puts JSON.generate(result)
      end
      if action == "lookup"
        target = args.shift
        raise ArgumentError unless target

        config.offline = true
        config.local_feeds = args unless args.empty?
        raise ArgumentError if config.local_feeds.empty?

        config.allowlist = config.blocklist = []
        result = ThreatIntelligence.analyze(target, config: config)
        raise ArgumentError if result[:error]

        return puts JSON.generate(result.providers.fetch(:local_feed, { matched: false }))
      end
      if action == "list"
        puts JSON.generate(files: config.local_feeds)
        return
      end
      raise ArgumentError unless %w[import stats validate].include?(action)

      output = args.pop if action == "import" && args.size >= 3 && args[-2] == "--output"
      args.pop if output
      files = args.empty? ? config.local_feeds : args
      raise ArgumentError if files.empty? && action != "stats"

      feed = LocalFeed.new(files, checksums: config.feed_checksums, public_key: config.feed_public_key, memory_limit: config.import_memory_limit)
      File.open(output, "wx", 0o600) { |io| feed.write_jsonl(io) } if output
      counts = Hash.new(0)
      feed.each_entry { |type, _, _| counts[type] += 1 }
      puts JSON.generate(valid: true, indicators: feed.size, records_by_type: counts)
    end

    def benchmark_offline(args, config)
      iterations = 1000
      OptionParser.new { |opts| opts.on("--iterations N", Integer) { |n| iterations = n } }.parse!(args)
      raise ArgumentError unless args.empty? && iterations.positive?

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      config.offline = true
      ThreatIntelligence.with_service(config: config) { |service| iterations.times { service.analyze("::1") } }
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      puts JSON.generate(rows: iterations, seconds: elapsed, rows_per_second: (iterations / elapsed).round)
    end
  end
end
