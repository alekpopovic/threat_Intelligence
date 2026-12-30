# frozen_string_literal: true


module ThreatIntelligence
  # Use one dedicated schema per feed. Writers serialize, readers see committed data.
  class PostgresFeed
    def initialize(config, connector: nil)
      require "pg" unless connector
      @config = config
      @parser = LocalFeed.new([], max_age: config.max_age)
      @pool = ConnectionPool.new(size: config.postgres_pool_size, timeout: config.timeout) { connector ? connector.call : PG.connect(config.database_url.to_s) }
      @pool.with do |db|
        db.transaction do
          db.exec("SELECT pg_advisory_xact_lock(78123906)")
          db.exec(<<~SQL)
            CREATE TABLE IF NOT EXISTS ti_feed_v1 (
              kind text NOT NULL, literal text NOT NULL, source text NOT NULL,
              score integer NOT NULL, expiry bigint, observed bigint, network cidr
            );
            CREATE INDEX IF NOT EXISTS ti_literal ON ti_feed_v1 USING hash(literal);
            CREATE INDEX IF NOT EXISTS ti_ranges ON ti_feed_v1 USING gist(network inet_ops);
            CREATE INDEX IF NOT EXISTS ti_expiry ON ti_feed_v1(expiry);
          SQL
        end
      end
    rescue StandardError
      close
      raise
    end

    # Keep connection details out of logs.
    def inspect
      "#<ThreatIntelligence::PostgresFeed>"
    end

    # Fetch matching evidence in a single snapshot.
    def lookup(type, value)
      address = type == :ip ? Target.ip(value)&.to_s : nil
      sql = "SELECT source,score,expiry,observed FROM ti_feed_v1 WHERE (kind=$1 AND literal=$2) OR network >>= $3::inet"
      rows = @pool.with { |db| db.exec_params(sql, [type, value, address]).values }
      @parser.summarize(rows.map do |source, score, expiry, observed|
        { source: source, score: score.to_i, expires_at: expiry&.to_i, observed_at: observed&.to_i }
      end)
    end

    # Replace all records only after successful parsing.
    def replace(paths)
      raise ArgumentError if paths.empty?

      write do |db|
        copy_replace(db, paths)
      end
    end

    # Apply removals and additions together.
    def update(add: [], remove: [])
      write { |db| import(db, remove, true) + import(db, add, false) }
    end

    # Discard expired rows.
    def prune_expired!
      write { |db| db.exec_params("DELETE FROM ti_feed_v1 WHERE expiry <= $1", [Time.now.to_i]).cmd_tuples }
    end

    # Close all owned connections.
    def close
      @pool&.shutdown(&:close)
    end

    private

    def write
      @pool.with do |db|
        db.transaction do
          db.exec("LOCK TABLE ti_feed_v1 IN SHARE ROW EXCLUSIVE MODE")
          yield db
        end
      end
    end

    def copy_replace(db, paths)
      db.exec("CREATE TEMP TABLE ti_stage (LIKE ti_feed_v1) ON COMMIT DROP")
      reader = FeedReader.new(paths, checksums: @config.feed_checksums, public_key: @config.feed_public_key, memory_limit: @config.import_memory_limit)
      db.copy_data("COPY ti_stage FROM STDIN WITH (FORMAT csv)") do
        reader.each do |type, key, row|
          literal = key.is_a?(IPAddr) ? "#{key}/#{key.prefix}" : key
          values = [type, literal, row[:source], row[:score], row[:expires_at], row[:observed_at], type == :cidr ? literal : nil]
          db.put_copy_data(CSV.generate_line(values))
        end
      end
      db.exec("DELETE FROM ti_feed_v1")
      db.exec("INSERT INTO ti_feed_v1 SELECT DISTINCT * FROM ti_stage")
      db.exec("SELECT count(*) FROM (SELECT DISTINCT kind,literal FROM ti_stage) d").getvalue(0, 0).to_i
    end

    def import(db, paths, remove)
      count = 0
      reader = FeedReader.new(paths, checksums: @config.feed_checksums, public_key: @config.feed_public_key, memory_limit: @config.import_memory_limit)
      reader.each do |type, key, row|
        literal = key.is_a?(IPAddr) ? "#{key}/#{key.prefix}" : key
        params = [type, literal, row[:source]]
        if remove
          count += db.exec_params("DELETE FROM ti_feed_v1 WHERE kind=$1 AND literal=$2 AND source=$3", params).cmd_tuples
        else
          sql = <<~SQL
            INSERT INTO ti_feed_v1 SELECT $1, $2, $3, $4::integer, $5::bigint, $6::bigint, $7::cidr
            WHERE NOT EXISTS (SELECT 1 FROM ti_feed_v1 WHERE kind=$1 AND literal=$2 AND source=$3 AND score=$4
              AND expiry IS NOT DISTINCT FROM $5 AND observed IS NOT DISTINCT FROM $6)
          SQL
          count += db.exec_params(sql, params + [row[:score], row[:expires_at], row[:observed_at], type == :cidr ? literal : nil]).cmd_tuples
        end
      end
      count
    end
  end
end
