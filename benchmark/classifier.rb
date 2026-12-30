# frozen_string_literal: true

require "threat_intelligence"
require_relative "urls_v2"
require_relative "urls_v3"
require_relative "urls_v4"
require_relative "urls_v5"

module ClassifierBenchmark
  class << self
    def run(version = "v1")
      config = ThreatIntelligence::Config.new
      config.offline = true
      dataset = { "v1" => nil, "v2" => URLsV2, "v3" => URLsV3, "v4" => URLsV4, "v5" => URLsV5 }.fetch(version)
      config.brands = dataset ? dataset.brands : ["orbit", "nova"]
      classifier = ThreatIntelligence::URLClassifier.new(config: config)
      rows = dataset ? dataset.rows : CSV.read(File.join(__dir__, "urls_v1.csv"), headers: true)
      outcomes = rows.map do |row|
        actual = classifier.classify(row["url"])[:classification]
        raise "Invalid fixture" unless %w[suspicious no_strong_indicators].include?(actual)

        expected = { "suspicious" => true, "ordinary" => false }.fetch(row["label"])
        positive = actual == "suspicious"
        outcome = if expected
          positive ? :tp : :fn
        else
          positive ? :fp : :tn
        end
        [row["group"], outcome]
      end
      groups = outcomes.group_by(&:first).merge("total" => outcomes)
      groups.transform_values { |samples| metrics(samples.map(&:last).tally) }
    end

    private

    def ratio(numerator, denominator)
      numerator.fdiv(denominator).round(4) if denominator.positive?
    end

    public

    def metrics(counts)
      tp, fp, tn, fn = [:tp, :fp, :tn, :fn].map { |key| counts.fetch(key, 0) }
      { tp: tp, fp: fp, tn: tn, fn: fn, precision: ratio(tp, tp + fp), recall: ratio(tp, tp + fn),
        f1: ratio(2 * tp, 2 * tp + fp + fn), false_positive_rate: ratio(fp, fp + tn),
        false_negative_rate: ratio(fn, fn + tp) }
    end
  end
end

puts JSON.pretty_generate(ClassifierBenchmark.run(ARGV.fetch(0, "v1"))) if $PROGRAM_NAME == __FILE__
