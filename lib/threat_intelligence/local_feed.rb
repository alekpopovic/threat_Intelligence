# frozen_string_literal: true

module ThreatIntelligence
  # One immutable snapshot per service. An absent entry contributes no score.
  class LocalFeed
    attr_reader :size

    def initialize(paths)
      @entries = {}
      paths.each_with_index { |path, index| import(path, index) }
      @size = @entries.size
      @ranges = NetworkIndex.new
      @entries.each { |(type, key), records| @ranges.add(key, records) if type == :cidr }
    end

    def lookup(type, value)
      entries = @entries[[type, value]]
      if type == :ip && !@ranges.empty?
        ip = Target.ip(value)
        entries = Set.new(entries || [])
        @ranges.matches(ip).each { |records| entries.merge(records) }
      end
      return unless entries

      summarize(entries)
    end

    def summarize(entries)
      now = Time.now.to_i
      active = entries.select { |entry| !entry[:expires_at] || entry[:expires_at] > now }
      return if active.empty?

      { matched: true, reputation_score: active.map { |e| e[:score] }.min,
        sources: active.map { |e| e[:source].dup }.uniq }
    end

    def each_entry
      @entries.each do |(type, key), records|
        value = type == :cidr ? "#{key}/#{key.prefix}" : key
        records.each { |record| yield type, value, record }
      end
    end

    def write_jsonl(io)
      @entries.each do |(type, value), records|
        literal = type == :cidr ? "#{value}/#{value.prefix}" : value
        records.each do |record|
          expiry = record[:expires_at]
          io.puts(JSON.generate(type: type, value: literal, source: record[:source],
            reputation_score: record[:score], expires_at: expiry && Time.at(expiry).utc.iso8601))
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
      rows.each { |row| add(row, index) }
    rescue ArgumentError, JSON::ParserError, CSV::MalformedCSVError, TypeError, KeyError
      raise ArgumentError, "Invalid local feed number #{index + 1}", cause: nil
    end

    def add(row, index)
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
      (@entries[key] ||= Set.new) << entry
    end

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
