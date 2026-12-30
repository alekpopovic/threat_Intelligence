# frozen_string_literal: true

require_relative "classifier"

history = JSON.parse(File.read(File.join(__dir__, "results.json")))
history.each_cons(2) do |(old_version, old_sets), (new_version, new_sets)|
  (old_sets.keys & new_sets.keys).each do |name|
    old_scores, new_scores = [old_sets, new_sets].map { |sets| ClassifierBenchmark.metrics(sets.fetch(name).transform_keys(&:to_sym)) }
    delta = new_scores.to_h { |key, value| [key, (value - old_scores.fetch(key)).round(6)] }
    puts JSON.generate(from: old_version, to: new_version, dataset: name, changes: delta)
  end
end
