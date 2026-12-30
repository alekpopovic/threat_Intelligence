# frozen_string_literal: true

RSpec.describe("Bulk result isolation") do
  let(:config) { ThreatIntelligence::Config.new.tap { |settings| settings.offline = true } }
  let(:service) { ThreatIntelligence::Service.new(config: config) }

  after { service.close }

  it "looks up a duplicate once and isolates nested values before yielding" do
    expect(service).to(receive(:analyze).once.and_call_original)
    first, second = service.bulk_analyze(["example.org"] * 2)
    first[:reputation][:reasons].clear
    first[:domain].replace("changed")
    expect(second[:domain]).to(eq("example.org"))
    expect(second[:reputation][:reasons]).to(eq(["Insufficient evidence"]))
    expect(second.risk_level).to(eq("unknown"))
  end

  it "preserves order through failed promises, duplicate failures and later batches" do
    allow(service).to(receive(:analyze).and_call_original)
    allow(service).to(receive(:analyze).with("broken").and_raise(IOError, "SECRET"))
    rows = service.bulk_analyze(["::1", "broken", "broken", "AS1"], max_concurrency: 3)
    expect(rows.map { |row| row[:ip] || row[:error_type] || row[:asn] }).to(eq(["::1", "WorkerError", "WorkerError", "1"]))
    expect(rows[1][:status]).to(eq("failed"))
    expect(rows.to_json).not_to(include("SECRET"))
  end

  it "does not swallow errors from the stream consumer" do
    expect { service.each_result(["::1"]) { raise IOError } }.to(raise_error(IOError))
  end

  it "uses exit 2 for worker failures" do
    allow(ThreatIntelligence::Service).to(receive(:new).and_return(service))
    allow(service).to(receive(:analyze).and_raise(IOError))
    expect do
      expect { ThreatIntelligence::CLI.run(["bulk", "example.org"]) }.to(raise_error(SystemExit) { |e| expect(e.status).to(eq(2)) })
    end.to(output(/WorkerError/).to_stdout)
  end
end

RSpec.describe("Cross-batch reuse") do
  it "evicts old values and never shares mutable evidence or reuses incomplete analyses" do
    config = ThreatIntelligence::Config.new
    config.bulk_cache_size = 1
    config.offline = true
    config.blocklist = %w[a.test b.test]
    ThreatIntelligence.with_service(config: config) do |service|
      expect(service).to receive(:analyze).exactly(5).times.and_call_original
      rows = service.bulk_analyze(%w[a.test a.test b.test a.test x.test x.test], max_concurrency: 1)
      rows.first[:reputation].clear
      expect(rows[1].risk_level).to eq("critical")
    end
    config.bulk_cache_size = -1
    expect { config.validate! }.to raise_error(ArgumentError)
  end
end
