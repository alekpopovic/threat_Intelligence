# frozen_string_literal: true

require "threat_intelligence/records"
require "active_job"

module ThreatIntelligence
  # Only trusted server configuration supplies URLs, public keys and directories.
  class FeedSync
    class << self
      attr_accessor :sources
    end
    self.sources = {}

    def initialize(organization, name)
      @store = RecordStore.new(organization: organization, actor: "feed-sync")
      source = self.class.sources.fetch([organization, name])
      @uri = URI(source.fetch(:url))
      raise ArgumentError unless @uri.is_a?(URI::HTTPS) && @uri.hostname && !@uri.userinfo && !@uri.fragment && !@uri.query

      @format = File.extname(@uri.path)
      raise ArgumentError unless %w[.csv .jsonl .json].include?(@format)

      @max_bytes = Integer(source.fetch(:max_bytes, 20_000_000))
      @keep = Integer(source.fetch(:keep, 5))
      raise ArgumentError unless @max_bytes.positive? && @keep.between?(2, 100)

      config = Config.new
      config.feed_public_key = source.fetch(:public_key)
      FeedReader.verifier(config.feed_public_key)
      @feed = @store.scope(Records::Feed).find_or_create_by!(name: name)
      @dir = File.join(source.fetch(:directory), Digest::SHA256.hexdigest(JSON.generate([organization, name])))
      Dir.mkdir(@dir, 0o700) unless Dir.exist?(@dir)
      @manager = FeedManager.new(@dir, config: config)
    end

    def path
      File.join(@dir, "current.jsonl")
    end

    def sync
      exclusive do
        @feed.reload
        request = Net::HTTP::Get.new(@uri, "Accept-Encoding" => "identity")
        request["If-None-Match"] = @feed.etag if @feed.etag
        request["If-Modified-Since"] = @feed.last_modified if @feed.last_modified
        Net::HTTP.start(@uri.hostname, @uri.port, use_ssl: true, open_timeout: 5, read_timeout: 15) do |http|
          http.request(request) do |response|
            if response.code == "304" && @feed.version && @manager.status[:version] == @feed.version
              @feed.update!(status: "unchanged")
            elsif response.code == "200"
              ingest(response)
            else
              raise IOError, "Unexpected feed response"
            end
          end
        end
        @feed.status
      rescue StandardError
        @feed.update!(status: "failed")
        @store.audit("feed.failed", @feed.name)
        raise IOError, "Feed synchronization failed", cause: nil
      end
    end

    def rollback(digest)
      exclusive do
        save(@manager.rollback(digest), "restored", nil, nil)
      end
    end

    private

    def exclusive
      File.open(File.join(@dir, "sync.lock"), File::RDWR | File::CREAT, 0o600) do |file|
        file.flock(File::LOCK_EX)
        yield
      end
    end

    def ingest(response)
      Tempfile.create(["download", @format], @dir) do |file|
        file.binmode
        response.read_body do |chunk|
          raise ArgumentError if file.pos + chunk.bytesize > @max_bytes

          file.write(chunk)
        end
        file.flush
        signature = Base64.strict_decode64(response.fetch("X-Feed-Signature"))
        File.binwrite("#{file.path}.sig", signature)
        info = @manager.update([file.path])
        save(info, "active", response["ETag"], response["Last-Modified"])
        versions = Dir[File.join(@dir, "*.jsonl")].reject { |p| File.symlink?(p) || p.end_with?("/#{@feed.version}.jsonl") }
        versions.sort_by { |p| File.mtime(p) }.reverse.drop(@keep - 1).each { |p| File.unlink(p) }
      rescue ArgumentError, KeyError, JSON::ParserError, CSV::MalformedCSVError
        File.rename(file.path, File.join(@dir, "quarantine.bin"))
        raise
      ensure
        File.unlink("#{file.path}.sig") if File.exist?("#{file.path}.sig")
      end
    end

    def save(info, status, etag, modified)
      @feed.update!(info.slice(:version, :active, :expired, :stale).merge(status: status, etag: etag, last_modified: modified))
      @store.audit("feed.#{status}", @feed.name)
      status
    end
  end

  class FeedSyncJob < ActiveJob::Base
    def perform(organization, name)
      FeedSync.new(organization, name).sync
    end
  end
end
