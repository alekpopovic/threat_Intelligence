# frozen_string_literal: true

module ThreatIntelligence
  # Track completed JSONL rows in a locked sidecar journal.
  class Resume
    attr_reader :count

    def initialize(path, fingerprint)
      @count = 0
      journal = "#{path}.resume"
      existing = File.exist?(journal)
      raise ArgumentError if !existing && File.exist?(path)

      mode = existing ? "r+b" : "w+xb"
      @log = File.open(journal, mode, 0o600)
      raise ArgumentError unless @log.flock(File::LOCK_EX | File::LOCK_NB)

      @output = File.open(path, mode, 0o600)
      if existing
        raise ArgumentError unless @log.gets == "#{fingerprint}\n"
        @log.each_line do |digest|
          line = @output.gets
          raise ArgumentError unless line && digest == "#{Digest::SHA256.hexdigest(line)}\n"

          @count += 1
        end
        # Only incomplete output after the last recorded write may be discarded.
        offset = @output.pos
        extra = @output.gets
        raise ArgumentError if extra && !@output.eof?

        @output.truncate(offset) if extra
        @output.rewind
      else
        @log.puts(fingerprint)
        @log.flush
      end
    rescue StandardError
      close
      raise
    end

    # Yield verified rows from disk followed by the incoming stream.
    def replay(stream)
      Enumerator.new do |rows|
        @count.times { rows << Result.new(JSON.parse(@output.gets, symbolize_names: true)) }
        @output.seek(0, IO::SEEK_END)
        stream.each { |result| rows << result }
      end
    end

    # Flush a JSON line before recording its digest.
    def puts(json)
      line = "#{json}\n"
      @output.write(line)
      @output.flush
      @log.puts(Digest::SHA256.hexdigest(line))
      @log.flush
    end

    # Release output and journal handles.
    def close
      @output&.close
      @log&.close
    end
  end
end
