# frozen_string_literal: true

module ThreatIntelligence
  class Result < Hash
    SCHEMA_VERSION = "1.0"
    SCHEMA_PATH = File.expand_path("report-v1.json", __dir__)

    def initialize(attributes)
      super()
      merge!(attributes)
      self[:schema_version] = SCHEMA_VERSION
    end

    def risk_level
      dig(:reputation, :risk_level) || "unknown"
    end

    def risk_score
      dig(:reputation, :risk_score)
    end

    def coverage
      dig(:reputation, :coverage) || 0
    end

    def evidence_quality
      dig(:reputation, :evidence_quality)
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

    def decision_reasons
      Decision.new(self).reasons
    end

    def verdict
      Decision.new(self).verdict
    end

    def requires_review?
      Decision.new(self).requires_review?
    end

    def malicious?
      verdict == :malicious
    end

    def suspicious?
      [:malicious, :suspicious, :inconclusive].include?(verdict)
    end
  end
end
