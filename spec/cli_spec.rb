# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::CLI) do
  it "prints JSON for a single local IP" do
    expect { described_class.run(["check", "::1"]) }.to(output(/"threat_detected": null/).to_stdout)
  end

  it "counts unknown results and invalid inputs in the bulk JSON" do
    results = ThreatIntelligence::Service.new.bulk_analyze(["::1", "invalid"])
    report = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(results))
    expect(report["summary"]).to(include("unknown" => 1, "errors" => 1))
    expect(report["summary"].values.sum).to(eq(report["total_analyzed"]))
  end

  it "does not expose credentials" do
    allow(ThreatIntelligence.config).to(receive(:redis_url).and_return("redis://:secret@localhost"))
    expect { described_class.run(["config"]) }.not_to(output(/secret/).to_stdout)
  end
end

RSpec.describe("CLI input and formats") do
  it "reads CSV, preserves input order and refuses to overwrite existing files" do
    require "tmpdir"
    Dir.mktmpdir do |dir|
      input = File.join(dir, "items.csv")
      output = File.join(dir, "results.jsonl")
      File.write(input, "target\n::1\nAS123\n")
      args = ["bulk", "--offline", "--file", input, "--output", output]
      ThreatIntelligence::CLI.run(args.dup)
      expect(File.readlines(output).map { |line| JSON.parse(line)["asn"] }).to(eq([nil, "123"]))
      expect { ThreatIntelligence::CLI.run(args) }.to(raise_error(SystemExit))
    end
  end

  it "lists capabilities and diagnostic information" do
    %w[help providers doctor version].each do |cmd|
      expect { ThreatIntelligence::CLI.run([cmd]) }.to(output(/\S/).to_stdout)
    end
  end
end
