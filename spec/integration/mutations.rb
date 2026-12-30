# frozen_string_literal: true

require "tmpdir"
require "json"
require "rbconfig"

mutations = [
  ["decision", "return :inconclusive", "return :malicious"],
  ["decision", "return :low_risk if @row", "return :unknown if @row"],
  ["decision", "return false if @row", "return true if @row"],
  ["scoring_engine", "spread >=", "spread >"],
  ["scoring_engine", "if count >=", "if count >"],
  ["scoring_engine", "coverage / 2", "coverage / 1"],
  ["evidence", "100 - abuse", "100 + abuse"],
]
Dir.mktmpdir do |dir|
  report = File.join(dir, "report.json")
  args = ["-Ilib", Gem.bin_path("rspec-core", "rspec"), "--format", "json", "--out", report,
          "spec/verdict_spec.rb", "spec/scoring_spec.rb", "spec/evidence_spec.rb", "spec/clients_spec.rb"]
  env = { "CI" => nil }
  abort "Baseline failed" unless system(env, RbConfig.ruby, *args, out: File::NULL)
  total = JSON.parse(File.read(report)).fetch("examples").size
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
      abort "Undetected or invalid mutation in #{name} at #{pattern}"
    end
    puts "Detected #{name} change at #{pattern}"
  end
end
