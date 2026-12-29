# frozen_string_literal: true

module ThreatIntelligence
  class Decision
    def initialize(row)
      @row = row
    end

    def verdict
      return :malicious if @row[:policy] == "block"
      return :low_risk if @row[:policy] == "allow"
      return :inconclusive if @row.dig(:reputation, :conflicting_evidence)
      return :malicious if %w[critical high].include?(level)
      return :suspicious if level == "medium" || @row.dig(:classification, :classification) == "suspicious"
      return :low_risk if level == "low"

      :unknown
    end

    def requires_review?
      return false if @row[:policy]

      @row[:status] != "success" || [:unknown, :inconclusive, :suspicious].include?(verdict)
    end

    def threat_detected
      return if [:inconclusive, :unknown].include?(verdict) || level == "unknown"

      verdict == :malicious
    end

    private

    def level
      @row.dig(:reputation, :risk_level) || "unknown"
    end
  end
end
