# frozen_string_literal: true

module ThreatIntelligence
  # Render STIX observable bundles from displayed service results.
  module STIXReport
    private

    # STIX 2.1 SCO namespace. Each supported observable has one contributing
    # property, with one algorithm for file hashes, so keys are already ordered.
    SCO_NAMESPACE = ["00abedb4aa42466c9c01fed23315a9b7"].pack("H*").freeze

    def observable_id(properties)
      bytes = Digest::SHA1.digest(SCO_NAMESPACE + JSON.generate(properties).b)
      bytes.setbyte(6, (bytes.getbyte(6).to_i & 0x0f) | 0x50)
      bytes.setbyte(8, (bytes.getbyte(8).to_i & 0x3f) | 0x80)
      bytes.unpack("H8H4H4H4H12").join("-")
    end

    def stix(rows)
      objects = rows.filter_map do |row|
        next if row[:url_redacted]

        type, properties = if row[:url]
          ["url", { value: row[:url] }]
        elsif row[:ip]
          [row[:ip].include?(":") ? "ipv6-addr" : "ipv4-addr", { value: row[:ip] }]
        elsif row[:domain]
          ["domain-name", { value: row[:domain] }]
        elsif row[:hash]
          algorithm = { 32 => "MD5", 40 => "SHA-1", 64 => "SHA-256" }.fetch(row[:hash].size)
          ["file", { hashes: { algorithm => row[:hash] } }]
        elsif row[:asn]
          ["autonomous-system", { number: row[:asn].to_i }]
        else
          next
        end
        properties.merge(type: type, spec_version: "2.1", id: "#{type}--#{observable_id(properties)}")
      end
      JSON.pretty_generate(type: "bundle", id: "bundle--#{SecureRandom.uuid}", objects: objects.uniq { |object| object[:id] })
    end
  end
end
