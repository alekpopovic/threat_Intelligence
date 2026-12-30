# frozen_string_literal: true

require_relative "classifier"
require "date"

# Input labels follow PhiUSIIL. Keep only features and registrable domains in memory.
module Temporal
  class << self
    def evaluate(path, cutoff, minimum: 30)
      config = ThreatIntelligence::Config.new
      config.offline = true
      classifier = ThreatIntelligence::URLClassifier.new(config: config)
      seen = Set.new
      training = []
      testing = []
      rejected = 0
      CSV.foreach(path, headers: true) do |row|
        date = Date.iso8601(row.fetch("date"))
        bad = { "0" => true, "1" => false }.fetch(row.fetch("label"))
        result = classifier.classify(row.fetch("URL"))
        if result[:classification] == "invalid"
          rejected += 1
          next
        end
        domain = result[:registered_domain] || result[:domain]
        if date < cutoff
          seen << domain
          training << [result[:indicators], bad]
        else
          testing << [domain, result[:indicators], result[:classification] == "suspicious", bad]
        end
      end
      checksum = Digest::SHA256.file(path).hexdigest
      model = ThreatIntelligence::SignalModel.new(training, version: checksum, minimum: minimum)
      testing.reject! { |domain, *| seen.include?(domain) }
      raise ArgumentError, "Need both classes on unseen domains" unless testing.map(&:last).uniq.size == 2

      results = [:baseline, :model].to_h do |mode|
        counts = testing.map do |_, signals, warning, bad|
          flagged = warning || (mode == :model && model.warning?(signals))
          bad ? (flagged ? :tp : :fn) : (flagged ? :fp : :tn)
        end.tally
        [mode, ClassifierBenchmark.metrics(counts)]
      end
      squared_error = testing.sum do |_, signals, _, bad|
        (model.probability(signals) - (bad ? 1 : 0))**2
      end
      baseline_rate = training.count(&:last).fdiv(training.size)
      test_rate = testing.count(&:last).fdiv(testing.size)
      results.merge(brier: squared_error.fdiv(testing.size), prevalence_shift: test_rate - baseline_rate, sha256: checksum, training: training.size, test: testing.size, rejected: rejected, cutoff: cutoff.iso8601)
    end
  end
end

puts JSON.pretty_generate(Temporal.evaluate(ARGV.fetch(0), Date.iso8601(ARGV.fetch(1)))) if $PROGRAM_NAME == __FILE__
