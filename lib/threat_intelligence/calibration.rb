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

    class << self
      # Wilson 95% interval for independently verified predictions in the bin.
      def interval(estimate)
        n = estimate.fetch(:samples).to_f
        p = estimate.fetch(:accuracy) / 100.0
        z = 1.96
        scale = 1 + z**2 / n
        center = (p + z**2 / (2 * n)) / scale
        width = z * Math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / scale
        { interval_95: [((center - width) * 100).round(2), ((center + width) * 100).round(2)] }
      end
    end

    private

    def index(score)
      raise ArgumentError unless score.is_a?(Integer) && score.between?(0, 100)

      [9, score / 10].min
    end
  end
end
