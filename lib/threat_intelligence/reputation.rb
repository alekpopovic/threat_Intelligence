# frozen_string_literal: true

module ThreatIntelligence
  # Legacy score summary used by individual checkers.
  module Reputation
    class << self
      # Average available reputation scores and assign a risk level.
      def summarize(*scores)
        available = scores.compact
        return { overall_score: nil, risk_level: "unknown" } if available.empty?

        score = (available.sum.to_f / available.size).round(2)
        level = case score
        when 80.. then "low"
        when 50.. then "medium"
        when 20.. then "high"
        else "critical"
        end
        { overall_score: score, risk_level: level }
      end
    end
  end
end
