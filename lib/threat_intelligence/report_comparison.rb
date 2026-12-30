# frozen_string_literal: true

module ThreatIntelligence
  # Compare schema-versioned JSON reports by displayed target and occurrence.
  class ReportComparison
    # @return [Array<Hash>] additions, removals and changes to evidence or decisions
    def compare(before, after)
      left = index(before)
      right = index(after)
      (left.keys | right.keys).filter_map do |key|
        next if left[key] == right[key]

        a = left.fetch(key, Array.new)
        b = right.fetch(key, Array.new)
        { type: key.first, target: key.last, before: a, after: b, changes: changes(a, b) }
      end
    end

    private

    def changes(before, after)
      Array.new([before.length, after.length].max) do |i|
        a = before[i]
        b = after[i]
        next { occurrence: i + 1, change: a ? "removed" : "added" } unless a && b

        old = a.fetch("overall_score", nil)
        current = b.fetch("overall_score", nil)
        fields = (a.keys | b.keys).select { |key| a[key] != b[key] }
        { occurrence: i + 1, fields: fields, score_delta: old.is_a?(Numeric) && current.is_a?(Numeric) ? (current - old).round(2) : nil }
      end
    end

    def index(report)
      raise ArgumentError unless report.is_a?(Hash) && report["schema_version"] == Result::SCHEMA_VERSION

      rows = report.fetch("results", [report["details"]])
      raise ArgumentError unless rows.is_a?(Array)

      rows.each_with_object(Hash.new) do |row, groups|
        raise ArgumentError unless row.is_a?(Hash) && row["schema_version"] == Result::SCHEMA_VERSION

        type = %w[url domain ip hash asn].find { |field| row[field] }
        value = row[type]
        raise ArgumentError unless (type && value.is_a?(String)) || row["error"]

        score = row["reputation"] || {}
        raise ArgumentError unless score.is_a?(Hash)

        snapshot = score.slice("risk_level", "overall_score", "confidence", "conflicting_evidence", "scoring_version", "thresholds", "minimum_sources", "profile",
          "coverage", "evidence_quality", "independent_sources", "calibration", "provider_statuses", "conflict_threshold")
        # @type var explanation: Array[untyped]
        explanation = Array(score["explanation"])
        snapshot["sources"] = explanation.filter_map do |entry|
          entry.slice("provider", "status", "reputation", "weight", "contribution") if entry.is_a?(Hash)
        end
        snapshot.merge!(row.slice("status", "policy", "url_redacted", "rule_matches"))
        if row["classification"].is_a?(Hash)
          snapshot["classification"] = row["classification"].slice("classification", "risk_score", "signal_weights", "indicators", "version")
        end
        (groups[[type, value]] ||= []) << snapshot
      end
    end
  end
end
