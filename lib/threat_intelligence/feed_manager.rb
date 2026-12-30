# frozen_string_literal: true

module ThreatIntelligence
  # Version local files in a dedicated, trusted directory. Publish via atomic rename.
  class FeedManager
    def initialize(directory, config: ThreatIntelligence.config)
      @dir = directory
      @config = config
    end

    # Validate the complete input before publishing the normalized version.
    def update(paths, dry_run: false)
      raise ArgumentError if paths.empty?

      feed = LocalFeed.new(paths, checksums: @config.feed_checksums, public_key: @config.feed_public_key, memory_limit: @config.import_memory_limit)
      raise ArgumentError if feed.size.zero?
      return summary(feed) if dry_run

      publish { |io| feed.write_jsonl(io) }
    end

    # Verify the active digest and report lifecycle counts.
    def status
      digest = current
      path = verified(digest)
      summary(LocalFeed.new([path], checksums: { path => digest })).merge(version: digest)
    end

    # Select a previously published, intact version.
    def rollback(digest)
      activate(verified(digest))
      status
    end

    # Keep a recoverable copy of the previous version and discard expired rows.
    def prune
      path = verified(current)
      now = Time.now.to_i
      publish do |io|
        File.foreach(path) do |line|
          expiry = JSON.parse(line)["expires_at"]
          io.write(line) unless expiry && Time.iso8601(expiry).to_i <= now
        end
      end
    end

    private

    def summary(feed)
      active = expired = stale = 0
      now = Time.now.to_i
      feed.each_entry do |_, _, row|
        if row[:expires_at] && row[:expires_at] <= now
          expired += 1
        elsif row[:observed_at] && now - row[:observed_at] > @config.max_age
          stale += 1
        else
          active += 1
        end
      end
      { indicators: feed.size, active: active, expired: expired, stale: stale }
    end

    def publish
      Dir.mkdir(@dir, 0o700) unless Dir.exist?(@dir)
      Tempfile.create("feed", @dir) do |file|
        yield file
        file.flush
        file.fsync
        digest = Digest::SHA256.file(file.path).hexdigest
        path = File.join(@dir, "#{digest}.jsonl")
        File.rename(file.path, path)
        activate(path)
      end
      status
    end

    def activate(path)
      Tempfile.create("current", @dir) do |file|
        File.unlink(file.path)
        File.symlink(File.basename(path), file.path)
        File.rename(file.path, File.join(@dir, "current.jsonl"))
      end
    end

    def current
      File.readlink(File.join(@dir, "current.jsonl")).delete_suffix(".jsonl")
    end

    def verified(digest)
      raise ArgumentError unless digest.match?(/\A[a-f0-9]{64}\z/)

      path = File.join(@dir, "#{digest}.jsonl")
      raise ArgumentError unless Digest::SHA256.file(path).hexdigest == digest

      path
    end
  end
end
