# frozen_string_literal: true

module ThreatIntelligence
  # Interpret policy, reputation, warnings and rule matches for one row.
  class Decision
    def initialize(row)
      @row = row
    end

    # Return the verdict symbol, giving explicit policy precedence.
    def verdict
      return :malicious if @row[:policy] == "block"
      return :low_risk if @row[:policy] == "allow"
      return :inconclusive if @row.dig(:reputation, :conflicting_evidence)
      return :malicious if %w[critical high].include?(level)
      return :suspicious if @row[:rule_matches]&.any? { |match| match[:action] == "flag" }
      return :suspicious if level == "medium" || @row.dig(:classification, :classification) == "suspicious"
      return :low_risk if level == "low"

      :unknown
    end

    # Return machine-readable codes for this decision.
    def reasons
      return ["policy_#{@row[:policy]}"] if @row[:policy]

      items = ["risk_#{level}"]
      items << "provider_conflict" if @row.dig(:reputation, :conflicting_evidence)
      items << "url_warning" if @row.dig(:classification, :classification) == "suspicious"
      items << "incomplete_analysis" unless @row[:status] == "success"
      @row[:rule_matches]&.each { |match| items << "rule_#{match[:name]}" }
      items
    end

    def requires_review?
      return false if @row[:policy]
      return true if @row[:rule_matches]&.any?

      @row[:status] != "success" || [:unknown, :inconclusive, :suspicious].include?(verdict)
    end

    # Return the legacy detection flag or nil for insufficient evidence.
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
