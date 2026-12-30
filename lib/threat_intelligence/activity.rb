# frozen_string_literal: true

module ThreatIntelligence
  # Bounded, redacted observations for the dashboard. Optional shared SQLite storage.
  class Activity
    attr_reader :limit

    def initialize(limit: 2000, path: nil)
      raise ArgumentError unless limit.is_a?(Integer) && limit.between?(1, 10_000)

      @limit = limit
      @mutex = Mutex.new
      @rows = Array.new
      return unless path

      require "sqlite3"
      File.open(path, File::CREAT | File::WRONLY, 0o600, &:close)
      @db = SQLite3::Database.new(path)
      @db.busy_timeout(5000)
      @db.execute("CREATE TABLE IF NOT EXISTS ti_activity_v1 (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
    end

    # Build the same redacted row for live responses and stored observations.
    def summary(result, at: Time.now)
      row = EventExport.new.event(result)
      if result[:url]
        uri = Target.url(result[:url])
        row[:target] = uri && Target.redact(uri, hide_path: true)
      end
      row.delete(:exported_at)
      row[:at] = at.getutc.iso8601
      row[:sources] = result.dig(:reputation, :provider_statuses) || Hash.new
      row[:coverage] = result.coverage
      row[:profile] = result.dig(:reputation, :profile)
      row[:scoring_version] = result.dig(:reputation, :scoring_version)
      row[:classifier] = result.dig(:classification, :version)
      row
    end

    # Append one bounded observation, evicting older records.
    def record(result, at: Time.now)
      payload = JSON.generate(summary(result, at: at))
      @mutex.synchronize do
        if @db
          @db.transaction(:immediate) do
            @db.execute("INSERT INTO ti_activity_v1(payload) VALUES (?)", [payload])
            @db.execute("DELETE FROM ti_activity_v1 WHERE id <= (SELECT id FROM ti_activity_v1 ORDER BY id DESC LIMIT 1 OFFSET ?)", [@limit])
          end
        else
          @rows.shift if @rows.size >= @limit
          @rows << payload
        end
      end
      nil
    end

    # Read newest entries first as independent hashes.
    def recent
      payloads = @mutex.synchronize do
        @db ? @db.execute("SELECT payload FROM ti_activity_v1 ORDER BY id DESC LIMIT ?", [@limit]).map(&:first) : @rows.reverse
      end
      payloads.map { |data| JSON.parse(data, symbolize_names: true) }
    end

    # Close the optional database connection.
    def close
      @mutex.synchronize { @db.close if @db && !@db.closed? }
    end
  end
end
