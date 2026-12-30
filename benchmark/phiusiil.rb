# frozen_string_literal: true

# Arvind Prasad and Shalini Chandra, PhiUSIIL Phishing URL (Website),
# UCI Machine Learning Repository, 2024. CC BY 4.0.
# https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
require_relative "classifier"

module PhiUSIIL
  class << self
    def partition(result, url)
      group = result[:registered_domain] || result[:domain] || url
      Digest::SHA256.hexdigest(group)[0, 8].to_i(16) % 5 == 0 ? "holdout" : "development"
    end

    def evaluate(path, subset: "all")
      raise ArgumentError unless %w[all development holdout].include?(subset)

      config = ThreatIntelligence::Config.new
      config.offline = true
      classifier = ThreatIntelligence::URLClassifier.new(config: config)
      counts = Hash.new(0)
      skipped = Hash.new(0)
      CSV.foreach(path, headers: true, encoding: "bom|utf-8") do |row|
        label = row.fetch("label")
        raise ArgumentError unless %w[1 0].include?(label)

        url = row.fetch("URL").to_s
        result = classifier.classify(url)
        next unless subset == "all" || partition(result, url) == subset

        actual = result[:classification]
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
      raise ArgumentError, "Empty cohort" if counts.empty? && skipped.empty?

      ClassifierBenchmark.metrics(counts).merge(rejected_phishing: skipped["0"], rejected_legitimate: skipped["1"])
    end
  end
end

if $PROGRAM_NAME == __FILE__
  path = ARGV.fetch(0)
  subset = ARGV.fetch(1, "all")
  metadata = { subset: subset, input_sha256: Digest::SHA256.file(path).hexdigest,
               gem: ThreatIntelligence::VERSION, ruby: RUBY_VERSION, public_suffix: PublicSuffix::VERSION,
               uri: URI::VERSION, addressable: Addressable::VERSION::STRING }
  puts JSON.generate(PhiUSIIL.evaluate(path, subset: subset).merge(environment: metadata))
end
