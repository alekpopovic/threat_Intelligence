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
      statuses = {}
      now = Time.now.to_i
      providers.each do |name, data|
        value = data[:reputation_score]
        abuse = data[:abuse_confidence_score]
        value = 100 - abuse if abuse.is_a?(Numeric)
        statuses[name] = evidence_status(name, data, value, now)
        reasons << "#{name} evidence expired" if statuses[name] == "expired"
        next unless statuses[name] == "scored"

        scores[name] = value
        weights[name] = @config.provider_options.fetch(name, {}).fetch(:weight, 1.0)
        reasons << "#{name} reputation #{value}"
      end
      eligible = statuses.reject do |name, status|
        [:otx, :misp].include?(name) || %w[disabled skipped contextual].include?(status)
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
      failed = statuses.values.count("failed")
      status = if count.zero?
        failed.positive? ? "failed" : "unknown"
      elsif count < eligible.size || score.nil? || failed.positive?
        "partial"
      else
        "success"
      end
      total_weight = weights.values.sum
      explanation = statuses.map do |name, state|
        entry = { provider: name, status: state }
        if scores.key?(name)
          share = weights[name].fdiv(total_weight)
          entry.merge!(reputation: scores[name], weight: weights[name], share: share.round(6),
            contribution: score && (scores[name] * share).round(6))
        end
        entry
      end
      { explanation: explanation, overall_score: score, risk_level: level, risk_score: score && (100 - score).round(2),
        status: status, confidence: confidence.round, conflicting_evidence: conflict,
        provider_statuses: statuses, providers_checked: statuses.values.count { |v| !%w[disabled skipped].include?(v) },
        providers_eligible: eligible.size, providers_available: count, reasons: reasons }
    end

    private

    def evidence_status(name, data, value, now)
      return data[:status] if %w[disabled skipped].include?(data[:status])
      return "failed" if data[:error] || data[:status] == "failed"
      date = data[:last_analysis_date]
      return "failed" unless date.nil? || (date.is_a?(Integer) && date.between?(0, now))

      return "contextual" if [:otx, :misp].include?(name) || data[:status] == "contextual"
      return "unmatched" if data[:matched] == false
      return "inconclusive" if value.nil?
      return "failed" unless value.is_a?(Numeric) && value.real? && (0..100).cover?(value)

      return "expired" if date && now - date > @config.max_age

      "scored"
    end
  end
end
