# frozen_string_literal: true

require_relative "classifier"

%w[v1 v2 v3 v4 v5].each do |version|
  total = ClassifierBenchmark.run(version).fetch("total")
  puts JSON.generate(version: version, **total)
  limit = version == "v5" ? 0.015 : 0.0
  abort "Classifier regression on #{version}" unless total.values_at(:precision, :recall, :f1).min >= 1 - limit &&
    total.values_at(:false_positive_rate, :false_negative_rate).max <= limit
end
