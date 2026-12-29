# frozen_string_literal: true

module ThreatIntelligence
  class ScoringEngine
    def initialize(config)
      @config = config
    end

    def evaluate(providers)
      reasons = []
      scores = {}
      weights = {}
      eligible = providers.reject do |name, data|
        [:otx, :misp].include?(name) || %w[disabled skipped contextual].include?(data[:status])
      end
      eligible.each do |name, data|
        next if data[:error]

        value = data[:reputation_score]
        value = 100 - data[:abuse_confidence_score] if data[:abuse_confidence_score].is_a?(Numeric)
        next unless value.is_a?(Numeric) && (0..100).cover?(value)

        date = data[:last_analysis_date]
        if date && (!date.is_a?(Integer) || Time.now.to_i - date > @config.max_age)
          reasons << "#{name} evidence expired"
          next
        end
        scores[name] = value
        weights[name] = @config.provider_options.fetch(name, {}).fetch(:weight, 1.0)
        reasons << "#{name} reputation #{value}"
      end
      count = scores.size
      conflict = count > 1 && scores.values.max - scores.values.min >= 50
      reasons << "Providers disagree" if conflict
      confidence = count.fdiv([eligible.size, @config.min_sources].max) * (conflict ? 50 : 100)
      score = nil
      level = "unknown"
      if count >= @config.min_sources
        score = (scores.sum { |name, n| n * weights[name] }.fdiv(weights.values.sum)).round(2)
        level = %w[critical high medium low][@config.thresholds.count { |threshold| score >= threshold }]
      else
        reasons << "Insufficient evidence"
      end
      failed = eligible.values.count { |data| data[:error] }
      status = if count.zero?
        failed.positive? ? "failed" : "unknown"
      elsif count < eligible.size || score.nil?
        "partial"
      else
        "success"
      end
      { overall_score: score, risk_level: level, risk_score: score && (100 - score).round(2),
        status: status, confidence: confidence.round, conflicting_evidence: conflict,
        providers_checked: providers.size, providers_eligible: eligible.size, providers_available: count, reasons: reasons }
    end
  end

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

    def malicious?
      %w[critical high].include?(risk_level)
    end

    def suspicious?
      malicious? || risk_level == "medium" || !!dig(:reputation, :conflicting_evidence) ||
        dig(:classification, :classification) == "suspicious"
    end
  end
end
