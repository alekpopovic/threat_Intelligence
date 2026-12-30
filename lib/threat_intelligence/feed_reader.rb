# frozen_string_literal: true

module ThreatIntelligence
  class FeedReader
    include Enumerable

    def initialize(paths)
      @paths = paths
    end

    def each
      return enum_for(:each) unless block_given?

      @paths.each_with_index do |path, index|
        import(path, index) do |row|
          key, entry = parse(row, index)
          yield key.first, key.last, entry
        end
      end
    end

    private

    def import(path, index)
      rows = case File.extname(path).downcase
      when ".csv" then CSV.foreach(path, headers: true).lazy.map(&:to_h)
      when ".jsonl" then File.foreach(path).lazy.reject { |line| line.strip.empty? }.map { |line| JSON.parse(line) }
      when ".json"
        data = JSON.parse(File.read(path))
        raise ArgumentError unless data.is_a?(Array)

        data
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

      entry = { source: source, score: raw.to_i, expires_at: expiry && Time.iso8601(expiry).to_i }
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
