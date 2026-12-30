# frozen_string_literal: true

require "tempfile"

module ThreatIntelligence
  # Validate local files and yield normalized rows one at a time.
  class FeedReader
    include Enumerable

    class << self
      # Read an Ed25519 public key in PEM format for detached signatures.
      def verifier(pem)
        raise ArgumentError unless pem.is_a?(String) && pem.start_with?("-----BEGIN PUBLIC KEY-----")
        key = OpenSSL::PKey.read(pem)
        raise ArgumentError unless key.oid == "ED25519"

        key
      rescue OpenSSL::PKey::PKeyError
        raise ArgumentError, "Invalid public key", cause: nil
      end
    end

    def initialize(paths, checksums: {}, public_key: nil, memory_limit: nil)
      @memory_limit = memory_limit
      @record_limit = memory_limit && [memory_limit, 1_048_576].min
      @verifier = self.class.verifier(public_key) if public_key
      @checksums = checksums
      @paths = paths
    end

    # Yield indicator type, normalized value and source record.
    def each
      return enum_for(:each) unless block_given?

      count = 0
      check_memory
      @paths.each_with_index do |path, index|
        verified(path) do |snapshot|
          import(snapshot, index) do |row|
            key, entry = parse(row, index)
            yield key.first, key.last, entry
            count += 1
            check_memory if @memory_limit && (count % 128).zero?
          end
        end
      end
      check_memory
    end

    private

    def check_memory
      return unless @memory_limit
      raise ArgumentError, "Memory accounting unavailable" unless File.readable?("/proc/self/status")

      kib = File.read("/proc/self/status")[/^VmRSS:\s+(\d+)/, 1]
      raise ArgumentError, "Import memory budget exceeded" unless kib && kib.to_i * 1024 <= @memory_limit
    end

    def verified(path)
      return yield(path) if @checksums.empty? && !@verifier

      expected = @checksums.fetch(path) { raise ArgumentError, "Missing feed checksum" } unless @checksums.empty?
      Tempfile.create(["ti-feed", File.extname(path)]) do |copy|
        File.open(path, "rb") { |source| IO.copy_stream(source, copy) }
        copy.flush
        digest = Digest::SHA256.file(copy.path).hexdigest
        raise ArgumentError, "Feed checksum mismatch" if expected && digest != expected
        if @verifier
          signature = File.binread("#{path}.sig", 65)
          unless signature&.bytesize == 64 && @verifier.verify(nil, signature, "threat-intelligence-feed-v1:#{digest}")
            raise ArgumentError, "Feed signature mismatch"
          end
        end

        yield copy.path
      end
    end

    def import(path, index)
      rows = case File.extname(path).downcase
      when ".csv" then CSV.foreach(path, headers: true, max_field_size: @record_limit).lazy.map(&:to_h)
      when ".jsonl" then File.foreach(path, "\n", @record_limit && @record_limit + 1).lazy.map do |line|
          raise ArgumentError if @record_limit && line.bytesize > @record_limit

          line unless line.strip.empty?
        end.compact.map { |line| JSON.parse(line.to_s) }
      when ".json" then JSONArray.new(path, limit: @record_limit)
      else raise ArgumentError
      end
      rows.each { |row| yield row }
    rescue ArgumentError, JSON::ParserError, CSV::MalformedCSVError, TypeError, KeyError
      raise ArgumentError, "Invalid local feed number #{index + 1}", cause: nil
    end

    public

    def parse(row, index)
      raise ArgumentError unless row.is_a?(Hash)

      value = row.fetch("value")
      raise ArgumentError unless value.is_a?(String) && value.bytesize.between?(1, 4096)

      key = normalize(row.fetch("type"), value.strip)
      source = row["source"] || "feed-#{index + 1}"
      raise ArgumentError unless source.is_a?(String) && source.match?(/\A[a-z0-9._-]{1,64}\z/i)

      raw = row.fetch("reputation_score", 0)
      raise ArgumentError unless raw.to_s.match?(/\A\d{1,3}\z/) && raw.to_i <= 100

      expiry = row["expires_at"]
      raise ArgumentError unless expiry.nil? || expiry.is_a?(String)

      observed = row["observed_at"]
      observed = Time.iso8601(observed).to_i if observed.is_a?(String)
      if row["observed_at"] && (!row["observed_at"].is_a?(String) || !observed.between?(0, Time.now.to_i))
        raise ArgumentError
      end
      entry = { source: -source, observed_at: observed, score: raw.to_i, expires_at: expiry && Time.iso8601(expiry).to_i }
      [key, entry]
    end

    private

    def normalize(type, value)
      case type
      when "cidr"
        return [:cidr, Target.network(value)]
      when "ip"
        ip = Target.ip(value)
        return [:ip, ip.to_s] if ip
      when "domain"
        host = Target.normalize(value)
        return [:domain, host] if Target.domain?(host)
      when "hash"
        return [:hash, value.downcase] if value.match?(/\A(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\z/i)
      when "url"
        uri = Target.url(value)
        return [:url, Target.redact(uri)] if uri && !uri.query && !uri.fragment
      when "asn"
        number = value.upcase.delete_prefix("AS")
        return [:asn, number] if number.match?(/\A[1-9]\d{0,9}\z/) && number.to_i <= 4_294_967_295
      end
      raise ArgumentError
    end
  end
end
