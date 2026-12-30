# frozen_string_literal: true

module ThreatIntelligence
  # Import supported STIX 2.1 cyber-observable objects.
  module STIX
    # Map input types to STIX object types.
    TYPES = { "ipv4-addr" => "ip", "ipv6-addr" => "ip", "domain-name" => "domain",
              "url" => "url", "autonomous-system" => "asn", "file" => "hash" }.freeze
    # Expected hexadecimal digest length for each supported algorithm.
    HASHES = { "SHA-256" => 64, "SHA-1" => 40, "MD5" => 32 }.freeze

    class << self
      # Write JSONL records with explicit source and reputation. Skip unsupported objects.
      def import(bundle, io, source:, reputation_score:)
        raise ArgumentError unless bundle.is_a?(Hash) && bundle["type"] == "bundle" && bundle["objects"].is_a?(Array)

        parser = FeedReader.new([])
        count = 0
        bundle["objects"].each do |object|
          raise ArgumentError unless object.is_a?(Hash)
          type = TYPES[object["type"]]
          next unless type
          raise ArgumentError unless object["spec_version"] == "2.1"

          value = case type
          when "hash"
            hashes = object["hashes"]
            next unless hashes.is_a?(Hash)
            algorithm = HASHES.keys.find { |key| hashes.key?(key) }
            next unless algorithm
            digest = hashes[algorithm]
            raise ArgumentError unless digest.is_a?(String) && digest.size == HASHES.fetch(algorithm)

            digest
          when "asn"
            raise ArgumentError unless object["number"].is_a?(Integer)
            object["number"].to_s
          else object["value"]
          end
          if type == "ip"
            ip = value.is_a?(String) && Target.ip(value)
            raise ArgumentError unless ip && ip.ipv4? == (object["type"] == "ipv4-addr")
          end
          row = { "type" => type, "value" => value, "source" => source, "reputation_score" => reputation_score }
          parser.parse(row, 0)
          io.puts(JSON.generate(row))
          count += 1
        end
        count
      end
    end
  end
end
