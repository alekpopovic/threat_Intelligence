# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::EventExport) do
  let(:generator) { ThreatIntelligence::ReportGenerator.new }
  let(:rows) do
    config = ThreatIntelligence::Config.new
    config.offline = config.redact_paths = true
    ThreatIntelligence.with_service(config: config) do |service|
      service.bulk_analyze(["http://example.org/login/SECRET?SECRET", "bad input"])
    end
  end

  it "produces framed records without raw evidence, paths, queries or error messages" do
    rows.first[:providers] = { fixture: { note: "SECRET" } }
    described_class::FORMATS.each do |format|
      output = generator.generate(rows, format: format)
      expect(output).not_to match(/SECRET|Unable to determine|providers/)
      documents = if format == "sentinel"
        JSON.parse(output)
      else
        output.lines.map { |line| JSON.parse(line) }
      end
      case format
      when "elastic", "opensearch"
        expect(documents.values_at(0, 2)).to eq([{ "index" => {} }] * 2)
        documents = documents.values_at(1, 3)
      when "ecs"
        documents = documents.map { |doc| doc.fetch("threat_intelligence") }
      when "ocsf"
        expect(documents.size).to eq(1)
        expect(documents.first.dig("unmapped", "verdict")).to eq("suspicious")
        next
      when "splunk"
        documents = documents.map { |doc| doc.fetch("event") }
      end
      expect(documents.map { |doc| doc.fetch("verdict") }).to eq(%w[suspicious unknown])
      expect(documents.last["status"]).to eq("failed")
    end
  end

  it "writes the first bulk record before requesting the next" do
    io = StringIO.new
    stream = Enumerator.new do |out|
      out << rows.first
      expect(io.string).to include("example.org")
      out << rows.last
    end
    generator.stream(stream, io, format: :sentinel)
    expect(JSON.parse(io.string).size).to eq(2)
    expect { ThreatIntelligence::CLI.run(["bulk", "example.org", "--offline", "--summary"]) }.to output(/"verdict":"unknown"/).to_stdout
  end
end
