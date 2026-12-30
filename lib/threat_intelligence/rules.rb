# frozen_string_literal: true

module ThreatIntelligence
  # Declarative thresholds for requesting manual review or raising a warning.
  class Rules
    # Allowed rule attributes.
    FIELDS = [:risk_at_least, :confidence_below, :sources_below].freeze

    def initialize(rules)
      raise ArgumentError unless rules.is_a?(Array)
      @rules = rules.map do |rule|
        unless rule.is_a?(Hash) && (rule.keys - FIELDS - [:name, :action]).empty? &&
            rule[:name].is_a?(String) && rule[:name].match?(/\A[a-z0-9_-]{1,48}\z/i) &&
            [:review, :flag].include?(rule[:action])
          raise ArgumentError, "Invalid decision rule"
        end
        conditions = rule.slice(*FIELDS)
        raise ArgumentError if conditions.empty? || !conditions.values.all? { |v| v.is_a?(Integer) && v.between?(0, 100) }

        rule.merge(name: rule[:name].dup.freeze).freeze
      end
    end

    # Return a proposed decision without changing the supplied row.
    def simulate(row)
      candidate = row.merge(rule_matches: matches(row))
      decision = Decision.new(candidate)
      { verdict: decision.verdict, requires_review: decision.requires_review?, reasons: decision.reasons,
        matches: candidate[:rule_matches] }
    end

    # Return matching names and actions. Explicit host policies take precedence.
    def matches(row)
      return [] if row[:policy] || row[:error]

      evidence = row.fetch(:reputation)
      @rules.select do |rule|
        (!rule.key?(:risk_at_least) || (evidence[:risk_score] && evidence[:risk_score] >= rule[:risk_at_least])) &&
          (!rule.key?(:confidence_below) || evidence.fetch(:confidence, 0) < rule[:confidence_below]) &&
          (!rule.key?(:sources_below) || evidence.fetch(:independent_sources, 0) < rule[:sources_below])
      end.map { |rule| { name: rule[:name], action: rule[:action].to_s } }
    end
  end
end
