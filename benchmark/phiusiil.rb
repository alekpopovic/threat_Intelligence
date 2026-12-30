# frozen_string_literal: true

# Arvind Prasad and Shalini Chandra, PhiUSIIL Phishing URL (Website),
# UCI Machine Learning Repository, 2024. CC BY 4.0.
# https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
require_relative "classifier"

module PhiUSIIL
  class << self
    def evaluate(path)
      config = ThreatIntelligence::Config.new
      config.offline = true
      classifier = ThreatIntelligence::URLClassifier.new(config: config)
      counts = Hash.new(0)
      skipped = Hash.new(0)
      CSV.foreach(path, headers: true, encoding: "bom|utf-8") do |row|
        label = row.fetch("label")
        raise ArgumentError unless %w[1 0].include?(label)

        actual = classifier.classify(row.fetch("URL").to_s)[:classification]
        if actual == "invalid"
          skipped[label] += 1
          next
        end
        flagged = actual == "suspicious"
        key = if label == "0"
          flagged ? :tp : :fn
        else
          flagged ? :fp : :tn
        end
        counts[key] += 1
      end
      ClassifierBenchmark.metrics(counts).merge(rejected_phishing: skipped["0"], rejected_legitimate: skipped["1"])
    end
  end
end

puts JSON.generate(PhiUSIIL.evaluate(ARGV.fetch(0))) if $PROGRAM_NAME == __FILE__
