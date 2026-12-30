# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Correlation) do
  it "links stored evidence and aggregates timestamps without fetching targets" do
    rows = [{ url: "https://example.org/?SECRET", timestamp: "2026-01-02T00:00:00Z", policy: "block" },
            { domain: "example.org", dns_info: { a_records: ["192.0.2.1"] } },
            { ip: "192.0.2.1", geolocation: { asn: 12 } }, { asn: "12" },
            { url: "https://example.org/", timestamp: "2026-01-01T00:00:00Z", policy: "allow" },
            { error: "invalid" }, { hash: "a" * 32 }, { hash: "a" * 32 }]
    result = described_class.new.analyze(rows)
    expect(result[:links].map { |link| link[:rows] }).to eq([[1, 2, 5], [2, 3], [3, 4], [7, 8]])
    expect(result[:timeline].first).to include(disputed: true, first_seen: "2026-01-01T00:00:00Z")
    expect(result.to_json).not_to include("SECRET")
    Tempfile.create do |file|
      rows.each { |row| file.puts(ThreatIntelligence::Result.new(row).to_json) }
      file.flush
      expect { ThreatIntelligence::CLI.run(["correlate", file.path]) }.to output(/disputed/).to_stdout
    end
  end
end
