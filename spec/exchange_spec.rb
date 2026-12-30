# frozen_string_literal: true

require "stringio"

RSpec.describe(ThreatIntelligence::STIX) do
  it "round trips supported observables and ignores non-observable objects" do
    config = ThreatIntelligence::Config.new
    config.offline = true
    rows = ThreatIntelligence.with_service(config: config) do |service|
      service.bulk_analyze(["192.0.2.1", "::1", "example.test", "AS99", "a" * 64, "https://example.test/"])
    end
    data = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(rows, format: :stix))
    data["objects"] << { "type" => "identity" }
    io = StringIO.new
    expect(described_class.import(data, io, source: "ops", reputation_score: 60)).to eq(6)
    expect(io.string.lines.map { |line| JSON.parse(line)["reputation_score"] }.uniq).to eq([60])
    data["objects"].first["spec_version"] = "2.0"
    expect { described_class.import(data, io, source: "ops", reputation_score: 60) }.to raise_error(ArgumentError)
  end
end
