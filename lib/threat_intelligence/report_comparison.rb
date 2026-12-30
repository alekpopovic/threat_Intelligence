# frozen_string_literal: true

module ThreatIntelligence
  class ReportComparison
    def compare(before, after)
      left = index(before)
      right = index(after)
      (left.keys | right.keys).filter_map do |key|
        next if left[key] == right[key]

        { type: key.first, target: key.last, before: left.fetch(key, []), after: right.fetch(key, []) }
      end
    end

    private

    def index(report)
      raise ArgumentError unless report.is_a?(Hash) && report["schema_version"] == Result::SCHEMA_VERSION

      rows = report.fetch("results", [report["details"]])
      raise ArgumentError unless rows.is_a?(Array)

      rows.each_with_object({}) do |row, groups|
        raise ArgumentError unless row.is_a?(Hash) && row["schema_version"] == Result::SCHEMA_VERSION

        type = %w[url domain ip hash asn].find { |field| row[field] }
        value = row[type]
        raise ArgumentError unless (type && value.is_a?(String)) || row["error"]

        score = row["reputation"] || {}
        raise ArgumentError unless score.is_a?(Hash)

        snapshot = score.slice("risk_level", "overall_score", "confidence", "conflicting_evidence", "scoring_version")
        snapshot.merge!(row.slice("status", "policy", "url_redacted"))
        snapshot["classification"] = row.dig("classification", "classification") if row["classification"].is_a?(Hash)
        (groups[[type, value]] ||= []) << snapshot
      end
    end
  end
end
