# frozen_string_literal: true

module ThreatIntelligence
  class CLI
    LEVELS = %w[low medium high critical].freeze

    class << self
      def run(args)
        command = args.shift
        config = ThreatIntelligence.config.dup
        case command
        when "help", "--help", "-h" then puts usage
        when "version", "--version", "-v" then puts VERSION
        when "providers"
          raise ArgumentError unless args.empty? || args == ["--status"]

          puts JSON.pretty_generate(providers(config.validate!))
        when "feeds"
          raise ArgumentError unless args.shift == "import" && !args.empty?

          output = args.pop if args.size >= 3 && args[-2] == "--output"
          args.pop if output
          feed = LocalFeed.new(args)
          File.open(output, "wx", 0o600) { |io| feed.write_jsonl(io) } if output
          puts JSON.generate(indicators: feed.size)
        when "benchmark"
          started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          config.offline = true
          ThreatIntelligence.with_service(config: config) { |service| 1000.times { service.analyze("::1") } }
          elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
          puts JSON.generate(rows: 1000, seconds: elapsed, rows_per_second: (1000 / elapsed).round)
        when "config", "doctor", "cache"
          if command == "cache" && args == ["clear", "--yes"]
            return clear_cache(config.validate!)
          end
          raise ArgumentError if command == "cache" && args != ["stats"]
          raise ArgumentError if command == "config" && !args.empty? && args != ["validate"]

          ThreatIntelligence.with_service(config: config) { |_| nil } if args == ["validate"]

          diagnostics(config.validate!, command)
        when "check", "bulk" then analyze(command, args, config)
        else
          warn usage
          exit(1)
        end
      rescue OptionParser::ParseError, ArgumentError, CSV::MalformedCSVError, SystemCallError, Redis::BaseError => e
        warn "Unable to complete command (#{e.class}). See threat_intelligence --help."
        exit(1)
      end

      private

      def usage
        <<~USAGE
          threat_intelligence check TARGET [options]
          threat_intelligence bulk TARGET... | --file INPUT [options]
          threat_intelligence providers [--status] | config [validate] | doctor | version | benchmark
          threat_intelligence feeds import FILE... [--output NEW.jsonl]
          threat_intelligence cache stats | cache clear --yes
          Options: --explain --timeout SECONDS --progress --fail-on low|medium|high|critical
                   --feed PATH --provider-concurrency N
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

      def analyze(command, args, config)
        options = { concurrency: 5 }
        OptionParser.new do |parser|
          parser.on("--explain") { options[:explain] = true }
          parser.on("--timeout SECONDS", Float) { |n| config.analysis_timeout = n }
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
        targets = if file&.end_with?(".csv")
          CSV.new(input, headers: true).lazy.map { |row| row.fetch("target") { raise ArgumentError } }
        elsif input
          input.each_line.lazy.map(&:strip).reject(&:empty?)
        else
          args
        end
        output = options[:output]
        format = options[:format] || File.extname(output.to_s).delete_prefix(".")
        format = "json" if format.empty?
        raise ArgumentError unless ReportGenerator::FORMATS.include?(format)

        service = Service.new(config: config)
        io = output ? File.open(output, "wx", 0o600) : $stdout
        stream = service.each_result(targets, max_concurrency: options[:concurrency])
        code = emit(stream, io, command, format, options)
        exit(code) unless code.zero?
      ensure
        input.close if input && input != $stdin
        io.close if io && io != $stdout
        service&.close
      end

      def emit(stream, io, command, format, options)
        generator = ReportGenerator.new
        code = 0
        count = 0
        threshold_hit = false
        checked = stream.lazy.map do |result|
          count += 1
          code = 2 if result[:status] == "failed" && code.zero?
          code = 1 if result[:error] && result[:error_type] != "WorkerError"
          warn "Result #{count} | #{result[:status]} | #{result.risk_level}" if options[:verbose]
          warn "Processed #{count}" if options[:progress] && (count % 100).zero?
          warn JSON.generate(verdict: result.verdict, explanation: result.explanation) if options[:explain]
          level = LEVELS.index(result.risk_level)
          threshold_hit = true if options[:threshold] && level && level >= options[:threshold]
          result
        end
        if command == "bulk" && %w[json csv jsonl].include?(format)
          generator.stream(checked, io, format: format)
        else
          rows = checked.to_a
          raise ArgumentError if rows.empty?

          io.puts(generator.generate(command == "check" ? rows.first : rows, format: format))
        end
        raise ArgumentError if count.zero?

        warn "Completed #{count}" if options[:progress]
        code.zero? && threshold_hit ? 3 : code
      end
    end
  end
end
