# frozen_string_literal: true

require "openssl"

module ThreatIntelligence
  # SQLite store of recent reputation snapshots keyed by a private HMAC identifier.
  class History
    def initialize(path, key:, limit: 100)
      require "sqlite3"
      raise ArgumentError unless key.is_a?(String) && key.bytesize >= 32 && limit.is_a?(Integer) && limit.positive?

      @mutex = Mutex.new
      @key = key.dup.freeze
      @limit = limit
      File.open(path, File::WRONLY | File::CREAT, 0o600, &:close) unless path == ":memory:"
      @db = SQLite3::Database.new(path)
      @db.busy_timeout(5000)
      @db.execute("CREATE TABLE IF NOT EXISTS ti_history (id INTEGER PRIMARY KEY, ref TEXT, snapshot TEXT)")
      @db.execute("CREATE INDEX IF NOT EXISTS ti_by_target ON ti_history(ref, id)")
    rescue StandardError
      @db&.close
      raise
    end

    # Display the history object without disclosing the key.
    def inspect
      "#<ThreatIntelligence::History>"
    end

    # Append a summary and prune older records for this target. Invalid inputs are skipped.
    def record(target, result)
      return if result[:error]

      ref = identifier(target)
      score = result[:reputation]
      context = score.slice(:profile, :thresholds, :minimum_sources, :conflict_threshold, :scoring_version, :methodology)
      context[:policy] = result[:policy]
      context[:classifier] = result.dig(:classification, :version)
      context[:providers] = score.fetch(:provider_statuses, Hash.new).keys.map(&:to_s).sort
      snapshot = { context: context, at: Time.now.utc.iso8601, verdict: result.verdict, status: result[:status],
                   reputation: result[:reputation].slice(:risk_level, :overall_score, :confidence, :scoring_version) }
      @mutex.synchronize do
        @db.transaction do
          @db.execute("INSERT INTO ti_history (ref, snapshot) VALUES (?, ?)", [ref, JSON.generate(snapshot)])
          @db.execute("DELETE FROM ti_history WHERE ref=? AND id <= (SELECT id FROM ti_history WHERE ref=? ORDER BY id DESC LIMIT 1 OFFSET ?)",
            [ref, ref, @limit])
        end
      end
    end

    # Summarize the retained window. Positive deltas mean better reputation.
    def trend(target)
      rows = entries(target)
      return { samples: 0 } if rows.empty?

      latest = rows.fetch(0)
      oldest = rows.fetch(-1)
      a = oldest.dig(:reputation, :overall_score)
      b = latest.dig(:reputation, :overall_score)
      comparable = rows.size > 1 && a && b && latest[:context] && rows.all? { |row| row[:context] == latest[:context] }
      { samples: rows.size, from: oldest[:at], to: latest[:at], verdict: latest[:verdict],
        verdict_changes: rows.each_cons(2).count { |pair| pair.fetch(0)[:verdict] != pair.fetch(1)[:verdict] },
        reputation_delta: comparable ? (b - a).round(2) : nil }
    end

    # Look up the exact trimmed input using the same secret. Newest first.
    def entries(target)
      @mutex.synchronize do
        @db.execute("SELECT snapshot FROM ti_history WHERE ref=? ORDER BY id DESC LIMIT ?", [identifier(target), @limit])
          .map { |row| JSON.parse(row.first, symbolize_names: true) }
      end
    end

    # Release the history database connection.
    def close
      @mutex.synchronize { @db.close unless @db.closed? }
    end

    private

    def identifier(target)
      OpenSSL::HMAC.hexdigest("SHA256", @key, target.to_s.strip)
    end
  end
end
