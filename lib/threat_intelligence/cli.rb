# frozen_string_literal: true

module ThreatIntelligence
  # Command dispatcher for the threat_intelligence executable.
  class CLI
    extend CLISettings

    # Risk levels ordered by increasing severity.
    LEVELS = %w[low medium high critical].freeze

    class << self
      # Consume the argument array and write output to the selected destination.
      def run(args)
        command = args.shift
        config = ThreatIntelligence.config.dup
        original = args.dup
        load_settings(config, args)
        case command
        when "history" then show_history(args)
        when "compare"
          raise ArgumentError unless args.size == 2

          puts JSON.pretty_generate(ReportComparison.new.compare(JSON.parse(File.read(args.fetch(0))), JSON.parse(File.read(args.fetch(1)))))
        when "completion" then completion(args)
        when "help", "--help", "-h" then puts usage
        when "version", "--version", "-v" then puts VERSION
        when "providers"
          if args == ["health", "--live"]
            report = ProviderHealth.new(config).check(ENV["TI_PROVIDER"].to_s.to_sym, ENV["TI_TYPE"].to_s.to_sym, ENV["TI_APPROVED_INDICATOR"].to_s)
            puts JSON.generate(report)
            exit(2) unless report[:success]
            return
          end
          if args == ["health"]
            return puts JSON.generate(configured: providers(config.validate!), live_checked: false)
          end
          raise ArgumentError unless args.empty? || args == ["--status"]

          puts JSON.pretty_generate(providers(config.validate!))
        when "feeds" then manage_feeds(args, config)
        when "benchmark" then benchmark_offline(args, config)
        when "config", "doctor", "cache"
          return init_settings(args) if command == "config" && args.first == "init"

          args.pop if command == "cache" && args == ["stats", "--json"]
          if command == "cache" && args == ["clear", "--yes"]
            return clear_cache(config.validate!)
          end
          raise ArgumentError if command == "cache" && args != ["stats"]
          raise ArgumentError if command == "config" && !args.empty? && args != ["validate"]

          ThreatIntelligence.with_service(config: config) { |_| nil } if args == ["validate"]

          diagnostics(config.validate!, command)
        when "check", "bulk" then analyze(command, args, config, original)
        else
          warn usage
          exit(1)
        end
      rescue JSON::ParserError, Psych::Exception, OptionParser::ParseError, ArgumentError, CSV::MalformedCSVError, SystemCallError, Redis::BaseError => e
        warn "Unable to complete command (#{e.class}). See threat_intelligence --help."
        exit(1)
      rescue StandardError => e
        raise unless defined?(SQLite3::Exception) && e.is_a?(SQLite3::Exception)

        warn "Unable to use SQLite database. Check permissions and integrity."
        exit(1)
      end

      private

      def usage
        <<~USAGE
          threat_intelligence history TARGET --history DATABASE [--trend]
          threat_intelligence compare OLD.json NEW.json
          threat_intelligence completion bash|zsh|fish
          threat_intelligence check TARGET [options]
          threat_intelligence bulk TARGET... | --file INPUT [options]
          threat_intelligence providers [--status] | config [validate] | doctor | version | benchmark
          threat_intelligence feeds lookup TARGET [FILE...]
          threat_intelligence feeds import FILE... [--output NEW.jsonl]
          threat_intelligence cache stats | cache clear --yes
          threat_intelligence feeds list | feeds validate FILE | feeds stats [FILE]
          threat_intelligence config init [PATH] [--interactive] | providers health [--live] | benchmark --iterations N
          Options: --profile balanced|strict|conservative --fail-on-review --config PATH --environment NAME --quiet
                   --summary --metrics json|prometheus --expanded-warnings --extended --resume --eta --explain --timeout SECONDS --progress --fail-on low|medium|high|critical
                   --feed PATH --provider-concurrency N --history DATABASE
          Options: --offline --redact-paths --no-share-path --verbose --concurrency N --output NEW_FILE
                   --format #{ReportGenerator::FORMATS.join("|")}
          Use --file - for stdin, or a CSV with a target column.
        USAGE
      end

      def providers(config)
        ([:virustotal, :abuseipdb] + Clients::Feed::TYPES.keys).to_h { |name| [name, config.enabled?(name)] }
      end

      def clear_cache(config)
        raise ArgumentError if config.offline || !config.redis_url || config.cache_store

        redis = Redis.new(url: config.redis_url)
        deleted = redis.scan_each(match: "#{config.cache_prefix}*").sum do |key|
          key.match?(/\A#{Regexp.escape(config.cache_prefix)}[a-f0-9]{64}\z/) ? redis.del(key) : 0
        end
        puts JSON.generate(deleted: deleted)
      ensure
        redis&.close
      end

      def diagnostics(config, command)
        info = { ruby: RUBY_VERSION, version: VERSION, providers: providers(config),
                 redis: !config.redis_url.nil?, ttl: config.cache_ttl, timeout: config.timeout,
                 rate_limit: config.rate_limit_per_minute }
        if command != "config" && config.redis_url && !config.offline
          redis = Redis.new(url: config.redis_url)
          info[:redis_alive] = redis.ping == "PONG"
          info[:cache_entries] = redis.scan_each(match: "#{config.cache_prefix}*").count if command == "cache"
        end
        puts JSON.pretty_generate(info)
      ensure
        redis&.close
      end

      def analyze(command, args, config, original)
        # @type var options: data
        options = { concurrency: 5 }
        OptionParser.new do |parser|
          parser.on("--history PATH") { |path| options[:history] = path }
          parser.on("--profile PROFILE", Config::PROFILES.keys.map(&:to_s)) { |value| config.scoring_profile = value.to_sym }
          parser.on("--fail-on-review") { options[:fail_review] = true }
          parser.on("--summary") { options[:summary] = true }
          parser.on("--metrics FORMAT", %w[json prometheus]) { |format| options[:metrics] = format }
          parser.on("--expanded-warnings") { config.expanded_warnings = true }
          parser.on("--extended") { options[:extended] = true }
          parser.on("--resume") { options[:resume] = true }
          parser.on("--quiet") { options[:quiet] = true }
          parser.on("--explain") { options[:explain] = true }
          parser.on("--timeout SECONDS", Float) { |n| config.analysis_timeout = n }
          parser.on("--eta") { options[:eta] = true }
          parser.on("--progress") { options[:progress] = true }
          parser.on("--provider-concurrency N", Integer) { |n| config.provider_concurrency = n }
          parser.on("--fail-on LEVEL", LEVELS) { |level| options[:threshold] = LEVELS.index(level) }
          parser.on("--feed PATH") { |path| config.local_feeds = config.local_feeds + [path] }
          parser.on("--offline") { config.offline = true }
          parser.on("--redact-paths") { config.redact_paths = true }
          parser.on("--no-share-path") { config.share_path = false }
          parser.on("--verbose") { options[:verbose] = true }
          parser.on("--file PATH") { |s| options[:file] = s }
          parser.on("--output PATH") { |s| options[:output] = s }
          parser.on("--concurrency N", Integer) { |n| options[:concurrency] = n }
          parser.on("--format FORMAT", ReportGenerator::FORMATS) { |s| options[:format] = s }
        end.parse!(args)
        file = options[:file]
        raise ArgumentError if file && (!args.empty? || command != "bulk")
        raise ArgumentError if !file && (args.empty? || (command == "check" && args.size != 1))

        input = file == "-" ? $stdin : File.open(file, "r") if file
        if options[:eta]
          raise ArgumentError if file == "-" || command != "bulk"
          options[:total] = if file&.end_with?(".csv")
            CSV.foreach(file, headers: true).count
          elsif file
            File.foreach(file).count { |line| !line.strip.empty? }
          else
            args.size
          end
        end
        targets = if file&.end_with?(".csv")
          CSV.new(input || raise(ArgumentError), headers: true).lazy.map { |row| row.fetch("target") { raise ArgumentError } }
        elsif input
          input.each_line.lazy.map(&:strip).reject(&:empty?)
        else
          args
        end
        output = options[:output]
        if options[:summary]
          raise ArgumentError if options[:format]

          options[:format] = "summary"
        end
        format = options[:format] || File.extname(output.to_s).delete_prefix(".")
        format = "json" if format.empty?
        raise ArgumentError if options[:extended] && !%w[csv jsonl].include?(format)
        raise ArgumentError unless ReportGenerator::FORMATS.include?(format)

        if options[:history]
          history = open_history(options[:history])
          config.history = history
        end
        if options[:metrics]
          metrics = Metrics.new
          config.observer = metrics
        end
        service = Service.new(config: config)
        if options[:resume]
          raise ArgumentError unless command == "bulk" && file && file != "-" && output && format == "jsonl"
          settings = original.index("--config")
          paths = [file, *config.local_feeds]
          paths << original[settings + 1] if settings
          hashes = paths.map { |path| Digest::SHA256.file(path).hexdigest }
          fingerprint = Digest::SHA256.hexdigest(JSON.generate([VERSION, original, hashes, providers(config)]))
          io = Resume.new(output, fingerprint)
          targets = targets.drop(io.count)
        else
          io = output ? File.open(output, "wx", 0o600) : $stdout
        end
        stream = service.each_result(targets, max_concurrency: options[:concurrency])
        stream = io.replay(stream) if io.is_a?(Resume)
        code = emit(stream, io, command, format, options)
        if metrics
          warn(options[:metrics] == "json" ? JSON.generate(metrics.snapshot) : metrics.prometheus)
        end
        exit(code) unless code.zero?
      ensure
        input.close if input && input != $stdin
        io.close if io && io != $stdout
        history&.close
        service&.close
      end

      def emit(stream, io, command, format, options)
        generator = ReportGenerator.new(extended: !!options[:extended])
        code = 0
        count = 0
        threshold_hit = false
        review = false
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        prior = options[:resume] ? io.count : 0
        checked = stream.lazy.map do |result|
          count += 1
          if options[:eta] && !options[:quiet] && count > prior && (count == prior + 1 || (count % 100).zero? || count == options[:total])
            elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
            remaining = [options[:total] - count, 0].max
            warn "Processed #{count}/#{options[:total]} | ETA #{(elapsed * remaining / (count - prior)).ceil}s"
          end
          review ||= result.requires_review?
          code = 2 if result[:status] == "failed" && code.zero?
          code = 1 if result[:error] && result[:error_type] != "WorkerError"
          warn "Result #{count} | #{result[:status]} | #{result.risk_level}" if options[:verbose] && !options[:quiet]
          warn "Processed #{count}" if options[:progress] && !options[:quiet] && (count % 100).zero?
          warn JSON.generate(verdict: result.verdict, decision_reasons: result.decision_reasons, explanation: result.explanation) if options[:explain]
          level = LEVELS.index(result.risk_level)
          threshold_hit = true if options[:threshold] && level && level >= options[:threshold]
          result
        end
        if command == "bulk" && (%w[json csv jsonl].include?(format) || EventExport::FORMATS.include?(format))
          checked = checked.drop(io.count) if options[:resume]
          generator.stream(checked, io, format: format)
        else
          rows = checked.to_a
          raise ArgumentError if rows.empty?

          report = generator.generate(command == "check" ? rows.first : rows, format: format)
          if format == "pdf"
            io.binmode
            io.write(report)
          else
            io.puts(report)
          end
        end
        raise ArgumentError if count.zero?

        warn "Completed #{count}" if options[:progress] && !options[:quiet]
        return code unless code.zero?
        return 3 if threshold_hit

        options[:fail_review] && review ? 4 : 0
      end
    end
  end
end
