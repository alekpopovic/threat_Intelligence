# frozen_string_literal: true

RSpec.describe("Extended decision reports") do
  it "preserves warnings, errors and stream parity" do
    config = ThreatIntelligence::Config.new
    config.offline = true
    rows = ThreatIntelligence.with_service(config: config) { |s| s.bulk_analyze(["http://example.org/login", "bad input", "example.org"]) }
    generator = ThreatIntelligence::ReportGenerator.new(extended: true)
    %w[csv jsonl].each do |format|
      io = StringIO.new
      generator.stream(rows, io, format: format)
      expect(io.string.strip).to(eq(generator.generate(rows, format: format).strip))
    end
    csv = CSV.parse(generator.generate(rows, format: :csv), headers: true)
    expect(csv["verdict"]).to(eq(%w[suspicious unknown unknown]))
    expect(JSON.parse(csv[0]["decision_reasons"])).to(include("url_warning"))
    expect(JSON.parse(generator.generate(rows.first, format: :jsonl))).to(include("requires_review" => true, "classification_score" => 25))
    [rows.first, rows.last].each { |row| expect(JSON.parse(generator.generate(row))["recommendations"]).not_to(be_empty) }
    expect(rows.first).not_to(have_key(:verdict))
  end
end
