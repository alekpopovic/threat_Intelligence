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

      @sample_counts = totals.freeze
      @prior = Math.log(totals.fetch(1).fdiv(totals.fetch(0)))
      @rates = counts.transform_values do |pair|
        [0, 1].map { |i| (pair[i] + 1).fdiv(totals.fetch(i) + 2) }
      end
    end

    # Only add a warning when at least one known signal is present.
    def warning?(signals)
      return false unless signals.any? { |name| @rates.key?(name) }

      probability(signals) >= @threshold
    end

    # Model output before applying the decision threshold. Not a calibrated probability.
    def probability(signals)
      odds = @prior
      @rates.each do |name, rates|
        good, bad = rates
        odds += Math.log(signals.include?(name) ? bad / good : (1 - bad) / (1 - good))
      end
      1.0 / (1 + Math.exp(-odds))
    end

    # Export model coefficients for signed JSON snapshots.
    def parameters
      { version: version, prior: @prior, threshold: @threshold, sample_counts: @sample_counts, rates: @rates }
    end

    class << self
      # Load only parameters verified by ModelRegistry.
      def restore(data)
        rates = data.fetch("rates")
        raise ArgumentError unless rates.is_a?(Hash) && rates.any? && rates.values.all? do |pair|
          pair.is_a?(Array) && pair.size == 2 && pair.all? { |n| n.is_a?(Float) && n.positive? && n < 1.0 }
        end

        model = allocate
        model.instance_variable_set(:@version, data.fetch("version").freeze)
        model.instance_variable_set(:@threshold, Float(data.fetch("threshold")))
        model.instance_variable_set(:@prior, Float(data.fetch("prior")))
        model.instance_variable_set(:@sample_counts, data.fetch("sample_counts").freeze)
        model.instance_variable_set(:@rates, rates)
        model
      end
    end
  end
end
