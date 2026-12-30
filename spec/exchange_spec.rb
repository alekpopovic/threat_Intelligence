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

RSpec.describe(ThreatIntelligence::TAXII) do
  let(:endpoint) { "https://example.test/collections/fixture/objects/" }

  it "paginates within the configured endpoint and hides tokens" do
    client = described_class.new(endpoint: endpoint, token: "PRIVATE")
    expect(client.inspect).not_to include("PRIVATE")
    stub_request(:get, endpoint).with(headers: { "Accept" => described_class::MIME, "Authorization" => "Bearer PRIVATE" })
      .to_return(body: '{"objects":[{"type":"file"}],"more":true,"next":"x&y"}')
    stub_request(:get, endpoint).with(query: { "next" => "x&y" }).to_return(body: '{"objects":[]}')
    expect(client.each_bundle.map { |page| page["objects"].size }).to eq([1, 0])
    expect { client.each_bundle(max_pages: 1).to_a }.to raise_error(ThreatIntelligence::Clients::InvalidResponseError)
  ensure
    client&.close
  end

  it "honors offline mode and rejects repeating cursors and insecure endpoints" do
    expect { described_class.new(endpoint: "http://example.test/objects/") }.to raise_error(ArgumentError)
    config = ThreatIntelligence::Config.new
    client = described_class.new(endpoint: endpoint, config: config)
    stub_request(:get, /example.test/).to_return(body: '{"more":true,"next":"same"}')
    expect { client.each_bundle.to_a }.to raise_error(ThreatIntelligence::Clients::InvalidResponseError)
    config.offline = true
    expect { client.each_bundle.to_a }.to raise_error(ThreatIntelligence::Clients::ConfigurationError)
  ensure
    client&.close
  end
end
