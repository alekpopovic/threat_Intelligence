# frozen_string_literal: true

module ThreatIntelligence
  # One immutable snapshot per service. An absent entry contributes no score.
  class LocalFeed
    attr_reader :size

    def initialize(paths, checksums: {}, max_age: nil, public_key: nil, memory_limit: nil)
      @max_age = max_age
      @entries = Hash.new
      FeedReader.new(paths, checksums: checksums, public_key: public_key, memory_limit: memory_limit).each do |type, key, record|
        (@entries[[type, key]] ||= Set.new) << record
      end
      @size = @entries.size
      @ranges = NetworkIndex.new
      @entries.each { |(type, key), records| @ranges.add(key, records) if type == :cidr }
    end

    # Return active evidence for an exact key or covering network.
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

    # Select the lowest active reputation score and include all active sources.
    def summarize(entries)
      now = Time.now.to_i
      active = entries.select { |entry| !entry[:expires_at] || entry[:expires_at] > now }
      active.reject! { |entry| @max_age && entry[:observed_at] && now - entry[:observed_at] > @max_age }
      best = active.min_by { |entry| [entry[:score], -(entry[:observed_at] || now)] }
      return unless best

      { matched: true, reputation_score: best[:score], last_analysis_date: best[:observed_at],
        provenance: active.map { |entry| { source: entry[:source].dup, reputation_score: entry[:score], observed_at: entry[:observed_at], expires_at: entry[:expires_at] } }.uniq,
        sources: active.map { |e| e[:source].dup }.uniq }
    end

    # Yield type, value and source record for each entry in the snapshot.
    def each_entry
      @entries.each do |(type, key), records|
        value = type == :cidr ? "#{key}/#{key.prefix}" : key
        records.each { |record| yield type, value, record }
      end
    end

    # Export one JSON line per record, including timestamps.
    def write_jsonl(io)
      @entries.each do |(type, value), records|
        literal = type == :cidr ? "#{value}/#{value.prefix}" : value
        records.each do |record|
          expiry = record[:expires_at]
          io.puts(JSON.generate(type: type, value: literal, source: record[:source],
            observed_at: record[:observed_at] && Time.at(record[:observed_at]).utc.iso8601,
            reputation_score: record[:score], expires_at: expiry && Time.at(expiry).utc.iso8601))
        end
      end
    end
  end
end
