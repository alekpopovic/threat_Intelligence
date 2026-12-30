# frozen_string_literal: true

module ThreatIntelligence
  # Group related observations by evidence already present in the supplied reports.
  class Correlation
    # Row numbers are one-based. Membership never changes an individual verdict.
    def analyze(rows)
      groups = Hash.new { |h, k| h[k] = [] }
      observations = Hash.new { |h, k| h[k] = [] }
      rows.each_with_index do |row, i|
        next if row[:error]

        kind = [:url, :domain, :ip, :hash, :asn].find { |key| row[key] }
        next unless kind

        value = row[kind]
        if kind == :url
          uri = Target.url(value.to_s)
          next unless uri

          value = Target.redact(uri)
        end
        observations[[kind, value]] << [i + 1, row[:timestamp], Decision.new(row).verdict]
        keys(row).uniq.each { |key| groups[key] << i + 1 }
      end
      links = groups.filter_map do |(kind, key), members|
        { kind: kind, value: key, rows: members } if members.size > 1
      end
      timeline = observations.map do |(kind, value), items|
        dates = items.filter_map { |item| item[1] && Time.iso8601(item[1]).utc.iso8601 }.sort
        verdicts = items.map(&:last).uniq
        { kind: kind, target: value, observations: items.size, first_seen: dates.first, last_seen: dates.last,
          verdicts: verdicts, disputed: verdicts.include?(:malicious) && verdicts.include?(:low_risk) }
      end
      { links: links, timeline: timeline }
    end

    private

    def keys(row)
      domain = row[:url] ? Target.url(row[:url])&.hostname : row[:domain]
      # @type var result: Array[[Symbol, String]]
      result = []
      result << [:domain, domain] if domain && !Target.ip(domain)
      result << [:hash, row[:hash]] if row[:hash]
      info = row[:domain_reputation] || row
      addresses = [row[:ip], domain, *Array(info.dig(:dns_info, :a_records))]
      addresses.compact.each do |value|
        ip = Target.ip(value.to_s)
        result << [:ip, ip.to_s] if ip
      end
      asn = row[:asn] || row.dig(:geolocation, :asn)
      result << [:asn, asn.to_s] if asn
      Array(row.dig(:providers, :local_feed, :sources)).each { |source| result << [:source, source] }
      result
    end
  end
end
