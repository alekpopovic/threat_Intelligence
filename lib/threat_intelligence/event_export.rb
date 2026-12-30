# frozen_string_literal: true

module ThreatIntelligence
  # Write allowlisted fields from service results to local ingestion files.
  class EventExport
    # Streaming formats for SIEM ingestion and compact decision reports.
    FORMATS = %w[elastic opensearch splunk sentinel summary ecs ocsf].freeze

    # Stream one result at a time, including failed rows.
    def stream(rows, io, format)
      raise ArgumentError unless FORMATS.include?(format)

      first = true
      io << "[" if format == "sentinel"
      rows.each do |row|
        fields = event(row)
        case format
        when "ecs", "ocsf"
          summary = Activity.new.summary(Result.new(row))
          # OCSF detection findings are limited to positive warnings.
          next if format == "ocsf" && ![:malicious, :suspicious].include?(summary[:verdict])

          io << JSON.generate(mapping(summary, format)) << "\n"
        when "elastic", "opensearch"
          io << "{\"index\":{}}\n" << JSON.generate(fields) << "\n"
        when "splunk"
          io << JSON.generate(sourcetype: "threat_intelligence", event: fields) << "\n"
        when "sentinel"
          io << "," unless first
          io << JSON.generate(fields)
        when "summary"
          io << JSON.generate(fields.slice(:target, :status, :verdict, :requires_review, :risk_level, :decision_reasons)) << "\n"
        end
        first = false
      end
      io << "]\n" if format == "sentinel"
    end

    # Map a redacted activity row into a portable event or detection finding.
    def mapping(row, format)
      at = row[:observed_at] || row.fetch(:at)
      id = row[:analysis_id] || Digest::SHA256.hexdigest(JSON.generate(row))
      details = row.slice(:verdict, :status, :risk_score, :indicator_type, :target, :requires_review)
      if format == "ecs"
        return { "@timestamp": at, event: { id: id, kind: "event", module: "threat_intelligence", action: row[:verdict] },
                 threat_intelligence: details }
      end

      { category_uid: 2, class_uid: 2004, activity_id: 1, type_uid: 200401, time: (Time.iso8601(at).to_f * 1000).to_i,
        severity_id: row[:verdict] == :malicious ? 4 : 3,
        metadata: { version: "1.3.0", product: { vendor_name: "ThreatIntelligence", name: "Ruby", version: VERSION } },
        finding_info: { uid: id, title: "Indicator review" }, unmapped: details }
    end

    # Format a CEF record for a local syslog relay. Strip URL paths before forwarding.
    def cef(row, syslog: false)
      fields = event(row)
      value = fields[:target].to_s
      value = Target.redact(Target.url(value) || raise(ArgumentError), hide_path: true) if row[:url]
      safe = value.gsub(/[=\\|[:cntrl:]]/) { |char| "%%%02X" % char.ord }
      severity = { malicious: 9, suspicious: 6, inconclusive: 5 }.fetch(fields[:verdict], 2)
      line = "CEF:0|ThreatIntelligence|Ruby|#{VERSION}|#{fields[:verdict]}|Indicator review|#{severity}|cs1Label=Target cs1=#{safe}"
      syslog ? "<134>1 #{Time.now.utc.iso8601} - threat-intelligence - - - #{line}" : line
    end

    # Select the public decision fields of a service result.
    def event(row)
      result = Result.new(row)
      kind = [:url, :domain, :ip, :hash, :asn].find { |key| result[key] }
      { analysis_id: row[:analysis_id], observed_at: row[:observed_at] || row[:timestamp],
        exported_at: Time.now.utc.iso8601, gem_version: VERSION, schema_version: Result::SCHEMA_VERSION,
        indicator_type: kind, target: kind && result[kind], status: result[:status], verdict: result.verdict,
        requires_review: result.requires_review?, decision_reasons: result.decision_reasons,
        risk_level: result.risk_level, risk_score: result.risk_score, confidence: result.confidence,
        classification_score: result.dig(:classification, :risk_score), indicators: result.indicators }
    end
  end
end
