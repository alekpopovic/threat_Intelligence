# frozen_string_literal: true

module ThreatIntelligence
  class Result < Hash
    def initialize(attributes)
      super()
      merge!(attributes)
    end

    def risk_level
      dig(:reputation, :risk_level) || "unknown"
    end

    def risk_score
      dig(:reputation, :risk_score)
    end

    def confidence
      dig(:reputation, :confidence) || 0
    end

    def providers
      self[:providers] || {}
    end

    def indicators
      dig(:classification, :indicators) || []
    end

    def explanation
      dig(:reputation, :explanation) || []
    end

    def verdict
      return :inconclusive if dig(:reputation, :conflicting_evidence)
      return :malicious if malicious?
      return :suspicious if suspicious?
      return :low_risk if risk_level == "low"

      :unknown
    end

    def requires_review?
      return false if self[:policy]

      self[:status] != "success" || [:unknown, :inconclusive, :suspicious].include?(verdict)
    end

    def malicious?
      !dig(:reputation, :conflicting_evidence) && %w[critical high].include?(risk_level)
    end

    def suspicious?
      malicious? || risk_level == "medium" || !!dig(:reputation, :conflicting_evidence) ||
        dig(:classification, :classification) == "suspicious"
    end
  end
end
