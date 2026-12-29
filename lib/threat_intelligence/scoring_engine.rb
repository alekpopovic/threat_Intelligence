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
      freshness = []
      now = Time.now.to_i
      providers.each do |name, data|
        evidence = Evidence.new(name, data, now: now, max_age: @config.max_age)
        value = evidence.score
        statuses[name] = evidence.status
        reasons << "#{name} evidence expired" if statuses[name] == "expired"
        next unless statuses[name] == "scored"

        freshness << 1.0 - evidence.age.fdiv(@config.max_age) if evidence.age
        scores[name] = value
        options = @config.provider_options.fetch(name, {})
        weights[name] = options.fetch(:weight, 1.0) * options.fetch(:reliability, 1.0)
        if evidence.age && @config.evidence_half_life
          periods = evidence.age.fdiv(@config.evidence_half_life)
          weights[name] *= 0.5**[periods, 40].min
        end
        reasons << "#{name} reputation #{value}"
      end
      eligible = statuses.reject do |name, status|
        [:otx, :misp].include?(name) || %w[disabled skipped contextual].include?(status)
      end
      count = scores.size
      conflict = count > 1 && scores.values.max - scores.values.min >= 50
      reasons << "Providers disagree" if conflict
      coverage = 100 * count.fdiv([eligible.size, @config.min_sources].max)
      quality = (100 * freshness.sum / freshness.size).round unless freshness.empty?
      confidence = conflict ? coverage / 2 : coverage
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
        coverage: coverage.round, evidence_quality: quality, dated_sources: freshness.size,
        status: status, confidence: confidence.round, conflicting_evidence: conflict,
        provider_statuses: statuses, providers_checked: statuses.values.count { |v| !%w[disabled skipped].include?(v) },
        providers_eligible: eligible.size, providers_available: count, reasons: reasons }
    end
  end
end
