# frozen_string_literal: true

module ThreatIntelligence
  class CLI
    class << self
      def run(args)
        command = args.shift
        config = ThreatIntelligence.config.dup
        case command
        when "help", "--help", "-h" then puts usage
        when "version", "--version", "-v" then puts VERSION
        when "providers" then puts JSON.pretty_generate(providers(config))
        when "config", "doctor", "cache"
          raise ArgumentError unless command != "cache" || args == ["stats"]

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
          threat_intelligence providers | config | doctor | cache stats | version
          Options: --offline --redact-paths --no-share-path --verbose --concurrency N --output NEW_FILE
                   --format #{ReportGenerator::FORMATS.join("|")}
          Use --file - for stdin, or a CSV with a target column.
        USAGE
      end

      def providers(config)
        result = { virustotal: !config.virustotal_api_key.to_s.strip.empty?,
                   abuseipdb: !config.abuseipdb_api_key.to_s.strip.empty? }
        Clients::Feed::TYPES.each_key { |name| result[name] = !!config.provider_options.dig(name, :enabled) }
        result
      end

      def diagnostics(config, command)
        info = { ruby: RUBY_VERSION, version: VERSION, providers: providers(config),
                 redis: !config.redis_url.nil?, ttl: config.cache_ttl, timeout: config.timeout,
                 rate_limit: config.rate_limit_per_minute }
        if command != "config" && config.redis_url && !config.offline
          redis = Redis.new(url: config.redis_url)
          info[:redis_alive] = redis.ping == "PONG"
          info[:cache_entries] = redis.scan_each(match: "threat_intelligence:v4:*").count if command == "cache"
        end
        puts JSON.pretty_generate(info)
      ensure
        redis&.close
      end

      def analyze(command, args, config)
        options = { concurrency: 5 }
        OptionParser.new do |parser|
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
        code = emit(stream, io, command, format, options[:verbose])
        exit(code) unless code.zero?
      ensure
        input.close if input && input != $stdin
        io.close if io && io != $stdout
        service&.close
      end

      def emit(stream, io, command, format, verbose)
        rows = []
        code = 0
        count = 0
        stream.each do |result|
          count += 1
          code = 2 if result[:status] == "failed" && code.zero?
          code = 1 if result[:error] && result[:error_type] != "WorkerError"
          warn "Result #{count} | #{result[:status]} | #{result.risk_level}" if verbose
          if format == "jsonl"
            io.puts(result.to_json)
          else
            rows << result
          end
        end
        raise ArgumentError if count.zero?

        unless format == "jsonl"
          io.puts(ReportGenerator.new.generate(command == "check" ? rows.first : rows, format: format))
        end
        code
      end
    end
  end
end
