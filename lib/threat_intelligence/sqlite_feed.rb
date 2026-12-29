# frozen_string_literal: true

module ThreatIntelligence
  class SQLiteFeed
    def initialize(path, paths)
      require "sqlite3"

      @mutex = Mutex.new
      @parser = LocalFeed.new([])
      File.open(path, File::WRONLY | File::CREAT, 0o600, &:close) unless path == ":memory:"
      @db = SQLite3::Database.new(path)
      @db.busy_timeout(5000)
      @db.execute("CREATE TABLE IF NOT EXISTS ti_entries_v1 (kind TEXT, literal TEXT, source TEXT, score INTEGER, expiry INTEGER)")
      @db.execute("CREATE INDEX IF NOT EXISTS ti_lookup_v1 ON ti_entries_v1(kind, literal)")
      replace(paths) unless paths.empty?
    rescue StandardError
      @db&.close
      raise
    end

    def replace(paths)
      snapshot = LocalFeed.new(paths)
      @mutex.synchronize do
        @db.transaction do
          @db.execute("DELETE FROM ti_entries_v1")
          @db.prepare("INSERT INTO ti_entries_v1 VALUES (?, ?, ?, ?, ?)") do |statement|
            snapshot.each_entry do |type, value, record|
              statement.execute!(type.to_s, value, record[:source], record[:score], record[:expires_at])
            end
          end
        end
      end
      snapshot.size
    end

    def lookup(type, value)
      sql = "SELECT source, score, expiry FROM ti_entries_v1 WHERE (kind = ? AND literal = ?)"
      params = [type.to_s, value]
      if type == :ip
        ip = Target.ip(value)
        return unless ip

        ranges = (0..(ip.ipv4? ? 32 : 128)).map { |bits| "#{ip.mask(bits)}/#{bits}" }
        sql += " OR (kind = 'cidr' AND literal IN (#{Array.new(ranges.size, "?").join(",")}))"
        params.concat(ranges)
      end
      rows = @mutex.synchronize { @db.execute(sql, params) }
      @parser.summarize(rows.map { |source, score, expiry| { source: source, score: score, expires_at: expiry } })
    end

    def close
      @mutex.synchronize { @db.close unless @db.closed? }
    end
  end
end
