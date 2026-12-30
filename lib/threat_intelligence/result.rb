# frozen_string_literal: true

module ThreatIntelligence
  # Hash-compatible report row. Test the execution status and verdict separately.
  class Result < Hash
    # Version of the serialized result contract.
    SCHEMA_VERSION = "1.0"
    # Location of the bundled result schema.
    SCHEMA_PATH = File.expand_path("report-v1.json", __dir__)

    def initialize(attributes)
      super()
      merge!(attributes)
      self[:schema_version] = SCHEMA_VERSION
    end

    # @return [String] critical, high, medium, low or unknown
    def risk_level
      dig(:reputation, :risk_level) || "unknown"
    end

    # @return [Numeric, nil] 100 minus reputation, or nil without quorum
    def risk_score
      dig(:reputation, :risk_score)
    end

    # @return [Integer] scoring coverage relative to eligible groups and minimum sources
    def coverage
      dig(:reputation, :coverage) || 0
    end

    # @return [Integer, nil] average freshness percentage of dated evidence
    def evidence_quality
      dig(:reputation, :evidence_quality)
    end

    # @return [Integer] coverage adjusted for conflict, in percent
    def confidence
      dig(:reputation, :confidence) || 0
    end

    # @return [Hash] normalized provider evidence by provider name
    def providers
      self[:providers] || {}
    end

    # @return [Array<String>] local URL warnings
    def indicators
      dig(:classification, :indicators) || []
    end

    # @return [Array<Hash>] weighted contributions or policy details
    def explanation
      dig(:reputation, :explanation) || []
    end

    # @return [Array<String>] policy, risk, warnings and rule identifiers
    def decision_reasons
      Decision.new(self).reasons
    end

    # @return [Symbol] malicious, suspicious, inconclusive, low_risk or unknown
    def verdict
      Decision.new(self).verdict
    end

    # @return [Boolean] whether execution, evidence or configured rules warrant review
    def requires_review?
      Decision.new(self).requires_review?
    end

    # @return [Boolean] true only for a malicious verdict
    def malicious?
      verdict == :malicious
    end

    # @return [Boolean] true for suspicious, malicious and inconclusive verdicts
    def suspicious?
      [:malicious, :suspicious, :inconclusive].include?(verdict)
    end
  end
end
