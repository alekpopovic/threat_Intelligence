# frozen_string_literal: true

module ThreatIntelligence
  # Samples are previously observed pairs of raw confidence and verified correctness.
  class Calibration
    def initialize(samples, minimum: 30)
      raise ArgumentError unless minimum.is_a?(Integer) && minimum.positive?

      @minimum = minimum
      @bins = Array.new(10) { [0, 0] }
      samples.each do |score, correct|
        raise ArgumentError unless [true, false].include?(correct)

        bin = @bins.fetch(index(score))
        bin[0] += 1
        bin[1] += 1 if correct
      end
    end

    # Return empirical correctness and bin size, or nil when support is insufficient.
    def estimate(score)
      count, correct = @bins.fetch(index(score))
      return if count < @minimum

      { accuracy: (100 * correct.fdiv(count)).round(2), samples: count }
    end

    private

    def index(score)
      raise ArgumentError unless score.is_a?(Integer) && score.between?(0, 100)

      [9, score / 10].min
    end
  end
end
