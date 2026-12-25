# frozen_string_literal: true

module ThreatIntelligence
  module Reputation
    class << self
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
