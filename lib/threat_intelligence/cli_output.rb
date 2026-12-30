# frozen_string_literal: true

module ThreatIntelligence
  # Write ordered reports and calculate exit status across new and replayed rows.
  class CLIOutput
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
        level = CLI::LEVELS.index(result.risk_level)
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
