# frozen_string_literal: true

module ThreatIntelligence
  # One immutable snapshot per service. An absent entry contributes no score.
  class LocalFeed
    attr_reader :size

    def initialize(paths, checksums: {})
      @entries = {}
      FeedReader.new(paths, checksums: checksums).each do |type, key, record|
        (@entries[[type, key]] ||= Set.new) << record
      end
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
        provenance: active.map { |entry| { source: entry[:source].dup, reputation_score: entry[:score], expires_at: entry[:expires_at] } }.uniq,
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
  end
end
