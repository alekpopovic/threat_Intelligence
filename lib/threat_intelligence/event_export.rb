# frozen_string_literal: true

module ThreatIntelligence
  # Write allowlisted fields from service results to local ingestion files.
  class EventExport
    # Streaming formats for SIEM ingestion and compact decision reports.
    FORMATS = %w[elastic opensearch splunk sentinel summary].freeze

    # Stream one result at a time, including failed rows.
    def stream(rows, io, format)
      raise ArgumentError unless FORMATS.include?(format)

      first = true
      io << "[" if format == "sentinel"
      rows.each do |row|
        fields = event(row)
        case format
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

    private

    def event(row)
      result = Result.new(row)
      kind = [:url, :domain, :ip, :hash, :asn].find { |key| result[key] }
      { exported_at: Time.now.utc.iso8601, gem_version: VERSION, schema_version: Result::SCHEMA_VERSION,
        indicator_type: kind, target: kind && result[kind], status: result[:status], verdict: result.verdict,
        requires_review: result.requires_review?, decision_reasons: result.decision_reasons,
        risk_level: result.risk_level, risk_score: result.risk_score, confidence: result.confidence,
        classification_score: result.dig(:classification, :risk_score), indicators: result.indicators }
    end
  end
end
