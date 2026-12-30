# frozen_string_literal: true

module ThreatIntelligence
  # Persistent local reputation storage. Opening with nonempty input paths replaces existing records.
  class SQLiteFeed
    class << self
      # Perform a read-only integrity check and verify expected feed columns.
      def healthy?(path)
        require "sqlite3"
        return false unless File.file?(path) && File.size?(path)

        db = SQLite3::Database.new(path, readonly: true)
        db.get_first_value("PRAGMA integrity_check") == "ok" &&
          db.table_info("ti_entries_v1").map { |col| col["name"] }.first(5) == %w[kind literal source score expiry]
      rescue SQLite3::Exception
        false
      ensure
        db&.close
      end

      # Create and check a new database. The destination must not already exist.
      def rebuild(destination, paths, **options)
        raise ArgumentError if paths.empty?
        File.open(destination, "wx", 0o600, &:close)
        created = true
        store = new(destination, paths, **options)
        store.close
        raise ArgumentError, "Failed integrity check" unless healthy?(destination)

        destination
      rescue StandardError
        File.unlink(destination) if created && File.file?(destination)
        raise
      end
    end

    def initialize(path, paths, read_only: false, checksums: {}, max_age: nil, public_key: nil, memory_limit: nil)
      @memory_limit = memory_limit
      @public_key = public_key&.dup
      @checksums = checksums.dup
      require "sqlite3"

      @mutex = Mutex.new
      @parser = LocalFeed.new([], max_age: max_age)
      @read_only = read_only
      if read_only
        raise ArgumentError unless paths.empty? && File.file?(path)

        @db = SQLite3::Database.new(path, readonly: true)
        @db.busy_timeout(5000)
        columns = @db.table_info("ti_entries_v1").map { |col| col["name"] }
        raise ArgumentError, "Incompatible SQLite feed" unless columns == %w[kind literal source score expiry observed]

        return
      end
      File.open(path, File::WRONLY | File::CREAT, 0o600, &:close) unless path == ":memory:"
      @db = SQLite3::Database.new(path)
      @db.busy_timeout(5000)
      # Keep committed snapshots readable while a large replacement spills to disk.
      @db.execute("PRAGMA journal_mode=WAL") unless path == ":memory:"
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
      prune_expired!
    rescue StandardError
      @db&.close
      raise
    end

    # @return [Integer] number of expired records deleted
    def prune_expired!
      raise ArgumentError, "Read-only SQLite feed" if @read_only

      @mutex.synchronize do
        @db.execute("DELETE FROM ti_entries_v1 WHERE expiry IS NOT NULL AND expiry <= ?", [Time.now.to_i])
        @db.changes
      end
    end

    # Stream all records into a replacement transaction.
    def replace(paths)
      raise ArgumentError, "Read-only SQLite feed" if @read_only

      count = 0
      @mutex.synchronize do
        @db.transaction do
          @db.execute("DELETE FROM ti_entries_v1")
          @db.prepare("INSERT OR IGNORE INTO ti_entries_v1 VALUES (?, ?, ?, ?, ?, ?)") do |statement|
            FeedReader.new(paths, checksums: @checksums, public_key: @public_key, memory_limit: @memory_limit).each do |type, value, record|
              value = "#{value}/#{value.prefix}" if value.is_a?(IPAddr)
              statement.execute!(type.to_s, value, record[:source], record[:score], record[:expires_at], record[:observed_at])
            end
          end
          count = @db.get_first_value("SELECT COUNT(*) FROM (SELECT DISTINCT kind, literal FROM ti_entries_v1)")
        end
      end
      count
    end

    # Apply removals and additions in one transaction.
    def update(add: [], remove: [])
      raise ArgumentError, "Read-only SQLite feed" if @read_only

      changed = 0
      @mutex.synchronize do
        @db.transaction do
          FeedReader.new(remove, checksums: @checksums, public_key: @public_key, memory_limit: @memory_limit).each do |type, key, record|
            key = "#{key}/#{key.prefix}" if key.is_a?(IPAddr)
            @db.execute("DELETE FROM ti_entries_v1 WHERE kind=? AND literal=? AND source=?", [type.to_s, key, record[:source]])
            changed += @db.changes
          end
          @db.prepare("INSERT OR IGNORE INTO ti_entries_v1 VALUES (?, ?, ?, ?, ?, ?)") do |statement|
            FeedReader.new(add, checksums: @checksums, public_key: @public_key, memory_limit: @memory_limit).each do |type, key, record|
              key = "#{key}/#{key.prefix}" if key.is_a?(IPAddr)
              statement.execute!(type.to_s, key, record[:source], record[:score], record[:expires_at], record[:observed_at])
              changed += @db.changes
            end
          end
        end
      end
      changed
    end

    # Checkpoint batches before replacing the live index. Restart with identical input files.
    # @yieldparam offset [Integer] number of staged rows
    # @return [Integer] input rows including duplicates
    def resume_import(paths, batch_size: 1000, restart: false)
      raise ArgumentError, "Read-only SQLite feed" if @read_only

      raise ArgumentError unless batch_size.is_a?(Integer) && batch_size.between?(1, 10_000) && !paths.empty?

      hashes = paths.to_h { |path| [path, Digest::SHA256.file(path).hexdigest] }
      fingerprint = Digest::SHA256.hexdigest(JSON.generate([VERSION, paths, hashes]))
      pins = @checksums.empty? ? hashes : @checksums
      raise ArgumentError unless hashes.all? { |path, sum| pins[path] == sum }

      offset = 0
      @mutex.synchronize do
        @db.transaction(:immediate) do
          @db.execute("CREATE TABLE IF NOT EXISTS ti_pending AS SELECT * FROM ti_entries_v1 WHERE 0")
          @db.execute("CREATE TABLE IF NOT EXISTS ti_import (fingerprint TEXT, position INTEGER)")
          previous = @db.get_first_row("SELECT fingerprint, position FROM ti_import")
          if previous && !restart
            raise ArgumentError, "Import inputs changed" unless previous.first == fingerprint
            offset = previous.last
          else
            clear_import
            @db.execute("INSERT INTO ti_import VALUES (?,0)", [fingerprint])
          end
        end
      end
      reader = FeedReader.new(paths, checksums: pins, public_key: @public_key, memory_limit: @memory_limit)
      reader.lazy.drop(offset).each_slice(batch_size) do |batch|
        checkpoint(fingerprint, offset) do
          @db.prepare("INSERT INTO ti_pending VALUES (?, ?, ?, ?, ?, ?)") do |statement|
            batch.each do |type, value, record|
              value = "#{value}/#{value.prefix}" if value.is_a?(IPAddr)
              statement.execute!(type.to_s, value, record[:source], record[:score], record[:expires_at], record[:observed_at])
            end
          end
          offset += batch.length
          @db.execute("UPDATE ti_import SET position=?", [offset])
        end
        yield offset if block_given?
      end
      checkpoint(fingerprint, offset) do
        @db.execute("DELETE FROM ti_entries_v1")
        @db.execute("INSERT OR IGNORE INTO ti_entries_v1 SELECT * FROM ti_pending")
        clear_import
      end
      offset
    end

    # Return active evidence for a normalized key, including matching network ranges.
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

    def checkpoint(fingerprint, position)
      @mutex.synchronize do
        @db.transaction(:immediate) do
          current = @db.get_first_row("SELECT fingerprint, position FROM ti_import")
          raise ArgumentError, "Concurrent import" unless current == [fingerprint, position]

          yield
        end
      end
    end

    def clear_import
      @db.execute("DELETE FROM ti_pending")
      @db.execute("DELETE FROM ti_import")
    end
    private :checkpoint, :clear_import

    # Close the database connection.
    def close
      @mutex.synchronize { @db.close unless @db.closed? }
    end
  end
end
