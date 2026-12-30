# frozen_string_literal: true

module ThreatIntelligence
  # Calculate weighted reputation using independent source groups and evidence age.
  class ScoringEngine
    # Version identifier for the scoring algorithm.
    VERSION = "1.3"

    def initialize(config)
      @config = config
    end

    # Evaluate a fixed set of provider responses using a shared timestamp across profiles.
    def compare(providers, type: nil, profiles: Config::PROFILES.keys)
      now = Time.now.to_i
      profiles.to_h do |name|
        config = @config.dup
        config.scoring_profile = name
        [name, self.class.new(config.validate!).evaluate_at(providers, now, type)]
      end
    end

    # @return [Hash] risk level, quorum, weights, coverage and conflicts
    def evaluate(providers)
      evaluate_at(providers, Time.now.to_i)
    end

    # Apply a type-specific calibration without changing provider weights.
    def evaluate_for(type, providers)
      evaluate_at(providers, Time.now.to_i, type)
    end

    protected

    def evaluate_at(providers, now, type = nil)
      # @type var reasons: Array[String]
      reasons = []
      # @type var scores: Hash[Symbol, Float]
      scores = {}
      # @type var weights: Hash[Symbol, Float]
      weights = {}
      # @type var statuses: Hash[Symbol, String]
      statuses = {}
      # @type var freshness: Array[Float]
      freshness = []
      # @type var quality_factors: Hash[Symbol, Float]
      quality_factors = {}
      enhanced = @config.scoring_version == "2.0"
      providers.each do |name, data|
        evidence = Evidence.new(name, data, now: now, max_age: @config.max_age)
        value = evidence.score
        statuses[name] = evidence.status
        reasons << "#{name} evidence expired" if statuses[name] == "expired"
        next unless statuses[name] == "scored"

        freshness << 1.0 - evidence.age.fdiv(@config.max_age) if evidence.age
        scores[name] = value.to_f
        options = @config.provider_options.fetch(name, Hash.new)
        weights[name] = options.fetch(:weight, 1.0) * options.fetch(:reliability, 1.0)
        if enhanced
          rate = options.fetch(:reliability_by_type, Hash.new).fetch(type, options.fetch(:reliability, 1.0)).to_f
          weights[name] = options.fetch(:weight, 1.0) * rate
          quality_factors[name] = rate
        end
        if evidence.age && @config.evidence_half_life
          periods = evidence.age.fdiv(@config.evidence_half_life)
          weights[name] *= 0.5**[periods, 40].min
          quality_factors[name] *= 0.5**[periods, 40].min if enhanced
        end
        reasons << "#{name} reputation #{value}"
      end
      eligible = statuses.reject do |name, status|
        [:otx, :misp].include?(name) || %w[disabled skipped contextual].include?(status)
      end
      group = lambda do |name|
        shared = @config.provider_options.dig(name, :source_group)
        shared ? [:shared, shared.to_s] : [:source, name]
      end
      groups = scores.keys.group_by(&group)
      groups.each_value do |members|
        next if members.one?

        # @type var values: Array[Float]
        values = members.map { |member| weights.fetch(member) }
        factor = values.max.to_f / values.sum.to_f
        members.each { |name| weights[name] = weights.fetch(name) * factor.to_f }
      end
      count = groups.size
      eligible_count = eligible.keys.map(&group).uniq.size
      spread = scores.empty? ? 0 : scores.values.max - scores.values.min
      conflict = spread >= @config.conflict_threshold
      conflict_sources = conflict ? scores.select { |_, n| [scores.values.min, scores.values.max].include?(n) }.keys : Array.new
      reasons << "Providers disagree" if conflict
      coverage = 100 * count.fdiv([eligible_count, @config.min_sources].max)
      quality = (100 * freshness.sum / freshness.size).round unless freshness.empty?
      confidence = conflict ? coverage / 2 : coverage
      if enhanced && count.positive?
        support = groups.values.sum { |members| members.map { |key| quality_factors.fetch(key) }.max.to_f }
        confidence *= support.fdiv(count)
      end
      score = nil
      level = "unknown"
      if count >= @config.min_sources
        score = (scores.sum { |name, n| n * weights[name] } / weights.values.sum.to_f).round(2)
        level = %w[critical high medium low][@config.thresholds.count { |threshold| score >= threshold }]
      else
        reasons << "Insufficient evidence"
      end
      failed = statuses.values.count("failed")
      status = if count.zero?
        failed.positive? ? "failed" : "unknown"
      elsif scores.size < eligible.size || score.nil? || failed.positive?
        "partial"
      else
        "success"
      end
      total_weight = weights.values.sum
      explanation = statuses.map do |name, state|
        # @type var entry: data
        entry = { provider: name, status: state }
        if scores.key?(name)
          entry[:quality_factor] = quality_factors[name] if enhanced
          share = weights[name].fdiv(total_weight)
          entry.merge!(reputation: scores[name], weight: weights[name], share: share.round(6),
            contribution: score && (scores[name] * share).round(6))
        end
        entry
      end
      model = type && @config.calibration_by_type[type]
      calibration = (model || @config.calibration)&.estimate(confidence.round) if score && !conflict
      calibration = calibration.merge(Calibration.interval(calibration)) if enhanced && calibration
      { calibration: calibration, scoring_version: @config.scoring_version, profile: @config.scoring_profile, thresholds: @config.thresholds.dup,
        minimum_sources: @config.min_sources, conflict_threshold: @config.conflict_threshold,
        conflict_sources: conflict_sources, spread: spread, explanation: explanation, overall_score: score, risk_level: level, risk_score: score && (100 - score).round(2),
        coverage: coverage.round, evidence_quality: quality, dated_sources: freshness.size,
        status: status, confidence: confidence.round, conflicting_evidence: conflict,
        provider_statuses: statuses, providers_checked: statuses.values.count { |v| !%w[disabled skipped].include?(v) },
        providers_eligible: eligible.size, providers_available: scores.size, independent_sources: count, reasons: reasons }
    end
  end
end
