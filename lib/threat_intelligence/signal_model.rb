# frozen_string_literal: true

module ThreatIntelligence
  # Bernoulli naive Bayes over named local signals. The score is uncalibrated.
  class SignalModel
    attr_reader :version

    def initialize(samples, version:, minimum: 30, threshold: 0.95)
      raise ArgumentError unless version.match?(/\A[a-zA-Z0-9_.-]{1,64}\z/) && minimum.positive? && threshold.between?(0.5, 1.0)

      @version = version.dup.freeze
      @threshold = threshold
      totals = [0, 0]
      counts = Hash.new { |hash, key| hash[key] = [0, 0] }
      samples.each do |signals, phishing|
        raise ArgumentError unless [true, false].include?(phishing)

        i = phishing ? 1 : 0
        totals[i] += 1
        signals.uniq.each { |signal| counts[signal][i] += 1 }
      end
      raise ArgumentError if totals.min.to_i < minimum || counts.empty?

      @prior = Math.log(totals.fetch(1).fdiv(totals.fetch(0)))
      @rates = counts.transform_values do |pair|
        [0, 1].map { |i| (pair[i] + 1).fdiv(totals.fetch(i) + 2) }
      end
    end

    # Only add a warning when at least one known signal is present.
    def warning?(signals)
      return false unless signals.any? { |name| @rates.key?(name) }

      odds = @prior
      @rates.each do |name, rates|
        good, bad = rates
        odds += Math.log(signals.include?(name) ? bad / good : (1 - bad) / (1 - good))
      end
      1.0 / (1 + Math.exp(-odds)) >= @threshold
    end
  end
end
