# frozen_string_literal: true

module ThreatIntelligence
  class SQLiteFeed
    def initialize(path, paths, checksums: {}, max_age: nil)
      @checksums = checksums.dup
      require "sqlite3"

      @mutex = Mutex.new
      @parser = LocalFeed.new([], max_age: max_age)
      File.open(path, File::WRONLY | File::CREAT, 0o600, &:close) unless path == ":memory:"
      @db = SQLite3::Database.new(path)
      @db.busy_timeout(5000)
      @db.execute("CREATE TABLE IF NOT EXISTS ti_entries_v1 (kind TEXT, literal TEXT, source TEXT, score INTEGER, expiry INTEGER)")
      @db.execute("PRAGMA temp_store=FILE")
      @db.execute("PRAGMA cache_size=-2048")
      @db.transaction(:immediate) do
        unless @db.table_info("ti_entries_v1").any? { |column| column["name"] == "observed" }
          @db.execute("ALTER TABLE ti_entries_v1 ADD COLUMN observed INTEGER")
        end
        @db.execute("DROP INDEX IF EXISTS ti_lookup_v1")
        @db.execute("DROP INDEX IF EXISTS ti_record_v1")
        @db.execute("CREATE UNIQUE INDEX IF NOT EXISTS ti_record_v2 ON ti_entries_v1(kind, literal, source, score, IFNULL(expiry, 'none'), IFNULL(observed, -1))")
      end
      replace(paths) unless paths.empty?
    rescue StandardError
      @db&.close
      raise
    end

    def replace(paths)
      count = 0
      @mutex.synchronize do
        @db.transaction do
          @db.execute("DELETE FROM ti_entries_v1")
          @db.prepare("INSERT OR IGNORE INTO ti_entries_v1 VALUES (?, ?, ?, ?, ?, ?)") do |statement|
            FeedReader.new(paths, checksums: @checksums).each do |type, value, record|
              value = "#{value}/#{value.prefix}" if type == :cidr
              statement.execute!(type.to_s, value, record[:source], record[:score], record[:expires_at], record[:observed_at])
            end
          end
          count = @db.get_first_value("SELECT COUNT(*) FROM (SELECT DISTINCT kind, literal FROM ti_entries_v1)")
        end
      end
      count
    end

    def update(add: [], remove: [])
      changed = 0
      @mutex.synchronize do
        @db.transaction do
          FeedReader.new(remove, checksums: @checksums).each do |type, key, record|
            key = "#{key}/#{key.prefix}" if type == :cidr
            @db.execute("DELETE FROM ti_entries_v1 WHERE kind=? AND literal=? AND source=?", [type.to_s, key, record[:source]])
            changed += @db.changes
          end
          @db.prepare("INSERT OR IGNORE INTO ti_entries_v1 VALUES (?, ?, ?, ?, ?, ?)") do |statement|
            FeedReader.new(add, checksums: @checksums).each do |type, key, record|
              key = "#{key}/#{key.prefix}" if type == :cidr
              statement.execute!(type.to_s, key, record[:source], record[:score], record[:expires_at], record[:observed_at])
              changed += @db.changes
            end
          end
        end
      end
      changed
    end

    def lookup(type, value)
      sql = "SELECT source, score, expiry, observed FROM ti_entries_v1 WHERE (kind = ? AND literal = ?)"
      params = [type.to_s, value]
      if type == :ip
        ip = Target.ip(value)
        return unless ip

        ranges = (0..(ip.ipv4? ? 32 : 128)).map { |bits| "#{ip.mask(bits)}/#{bits}" }
        sql += " OR (kind = 'cidr' AND literal IN (#{Array.new(ranges.size, "?").join(",")}))"
        params.concat(ranges)
      end
      rows = @mutex.synchronize { @db.execute(sql, params) }
      @parser.summarize(rows.map { |source, score, expiry, observed| { observed_at: observed, source: source, score: score, expires_at: expiry } })
    end

    def close
      @mutex.synchronize { @db.close unless @db.closed? }
    end
  end
end
