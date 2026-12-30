# frozen_string_literal: true

require "tmpdir"
require "json"
require "rbconfig"

mutations = [
  ["decision", "return :inconclusive", "return :malicious"],
  ["decision", "return :low_risk if @row", "return :unknown if @row"],
  ["decision", "return false if @row", "return true if @row"],
  ["decision", "return :malicious if @row", "return :unknown if @row"],
  ["decision", "%w[critical high]", "%w[high]"],
  ["decision", "%w[critical high]", "%w[critical]"],
  ["decision", "level == \"medium\"", "false"],
  ["decision", "level == \"low\"", "false"],
  ["decision", "@row[:status] != \"success\" ||", "false ||"],
  ["decision", "[:unknown, :inconclusive, :suspicious]", "[:unknown, :suspicious]"],
  ["decision", "\"provider_conflict\"", "\"missing\""],
  ["decision", "\"url_warning\"", "\"missing\""],
  ["decision", "\"incomplete_analysis\"", "\"missing\""],
  ["decision", "verdict == :malicious", "verdict != :malicious"],
  ["decision", "match[:action] == \"flag\"", "false"],
  ["scoring_engine", "spread >=", "spread >"],
  ["scoring_engine", "if count >=", "if count >"],
  ["scoring_engine", "coverage / 2", "coverage / 1"],
  ["scoring_engine", "scores.values.max - scores.values.min", "scores.values.max + scores.values.min"],
  ["scoring_engine", "100 - score", "100 + score"],
  ["scoring_engine", "0.5**", "1.0**"],
  ["scoring_engine", "* options.fetch(:reliability, 1.0)", "* 1.0"],
  ["scoring_engine", "values.max.to_f / values.sum.to_f", "1.0"],
  ["scoring_engine", "groups.size", "scores.size"],
  ["scoring_engine", "count.fdiv", "0.fdiv"],
  ["scoring_engine", "score >= threshold", "score < threshold"],
  ["scoring_engine", "scores[name] * share", "scores[name] + share"],
  ["scoring_engine", "weights[name].fdiv(total_weight)", "weights[name].fdiv(total_weight + 1)"],
  ["scoring_engine", "confidence: confidence.round", "confidence: 0"],
  ["scoring_engine", "\"Insufficient evidence\"", "\"wrong\""],
  ["scoring_engine", "freshness << 1.0", "freshness << 0.0"],
  ["scoring_engine", ":otx, :misp", ":otx, :misp, :a"],
  ["scoring_engine", "\"expired\"", "\"missing\""],
  ["scoring_engine", "scores.size < eligible.size", "false"],
  ["scoring_engine", "scores.sum { |name, n| n * weights[name] }", "scores.sum { |name, n| n + weights[name] }"],
  ["evidence", "100 - abuse", "100 + abuse"],
  ["evidence", "100.0 - abuse", "100.0 + abuse"],
  ["evidence", "age > max_age", "age < max_age"],
  ["evidence", "\"unmatched\"", "\"scored\""],
  ["evidence", "\"inconclusive\"", "\"failed\""],
  ["evidence", "\"contextual\" if", "\"failed\" if"],
  ["evidence", "date.between?(0, now)", "true"],
  ["evidence", "(0..100)", "(0..101)"],
  ["evidence", "value.finite?", "false"],
  ["evidence", "depth > 24", "depth > 100"],
  ["evidence", "\"InvalidResponseError\"", "\"WrongError\""],
  ["result", "verdict == :malicious", "verdict != :malicious"],
  ["result", "[:malicious, :suspicious, :inconclusive]", "[:malicious, :suspicious]"],
  ["result", "Decision.new(self).reasons", "[]"],
  ["result", "Decision.new(self).requires_review?", "false"],
  ["calibration", "count < @minimum", "count <= @minimum"],
  ["calibration", "correct.fdiv(count)", "count.fdiv(correct)"],
  ["calibration", "score / 10", "score / 20"],
  ["calibration", "if correct", "unless correct"],
  ["rules", ">= rule[:risk_at_least]", "> rule[:risk_at_least]"],
  ["rules", "< rule[:confidence_below]", "> rule[:confidence_below]"],
  ["rules", "< rule[:sources_below]", "> rule[:sources_below]"],
]
Dir.mktmpdir do |dir|
  report = File.join(dir, "report.json")
  args = ["-Ilib", Gem.bin_path("rspec-core", "rspec"), "--format", "json", "--out", report,
          "spec/verdict_spec.rb", "spec/scoring_spec.rb", "spec/evidence_spec.rb", "spec/clients_spec.rb",
          "spec/calibration_spec.rb", "spec/rules_spec.rb", "spec/input_contracts_spec.rb"]
  env = { "CI" => nil }
  abort "Baseline failed" unless system(env, RbConfig.ruby, *args, out: File::NULL)
  total = JSON.parse(File.read(report)).fetch("examples").size
  missed = []
  mutations.each do |name, pattern, replacement|
    src = File.read("lib/threat_intelligence/#{name}.rb")
    raise "Missing mutation #{pattern}" unless src.include?(pattern)
    mutant = File.join(dir, "mutant.rb")
    File.write(mutant, "require 'threat_intelligence'\n" + src.sub(pattern, replacement))
    File.unlink(report)
    success = system(env, RbConfig.ruby, *args, "--require", mutant, out: File::NULL, err: File::NULL)
    results = JSON.parse(File.read(report))
    failed = results.fetch("examples").select { |row| row["status"] == "failed" }
    if success || results["examples"].size != total || failed.none? { |row| row.dig("exception", "class") == "RSpec::Expectations::ExpectationNotMetError" }
      missed << "#{name} at #{pattern}"
      next
    end
  end
  puts "Detected #{mutations.size - missed.size} of #{mutations.size} mutations"
  abort missed.join("\n") unless missed.empty?
end
