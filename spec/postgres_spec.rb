# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::PostgresFeed) do
  it "binds values, normalizes networks and closes pooled connections" do
    config = ThreatIntelligence::Config.new
    config.database_url = "postgresql://example.org/fixture"
    config.storage = :postgresql
    connection = double
    allow(connection).to receive(:transaction).and_yield
    allow(connection).to receive(:copy_data).and_yield
    expect(connection).to receive(:put_copy_data).with("cidr,192.0.2.0/24,feed-1,0,,,192.0.2.0/24\n")
    expect(connection).to receive(:put_copy_data).with("domain,example.test,feed-1,0,,,\n")
    allow(connection).to receive(:exec).and_return(double(getvalue: "2"))
    allow(connection).to receive(:exec_params).and_return(double(cmd_tuples: 1, values: [["feed", "0", nil, nil]]))
    expect(connection).to receive(:close)
    store = described_class.new(config.validate!, connector: -> { connection })
    expect(store.inspect).not_to include("example.org")
    Tempfile.create(["feed", ".csv"]) do |file|
      file.write("type,value\ncidr,192.0.2.0/24\ndomain,example.test\n")
      file.flush
      expect(store.replace([file.path])).to eq(2)
      expect(store.update(add: [file.path])).to eq(2)
      expect(store.update(remove: [file.path])).to eq(2)
      expect(connection).to have_received(:exec_params).with(/DELETE/, [:cidr, "192.0.2.0/24", "feed-1"])
      expect(store.lookup(:ip, "192.0.2.4")).to include(reputation_score: 0)
      expect(store.prune_expired!).to eq(1)
    end
    store.close
    config.offline = true
    expect { config.validate! }.to raise_error(ArgumentError)
  end
end

RSpec.describe("PostgreSQL service configuration") do
  it "handles pool startup failure and routes compatible storage through the service" do
    config = ThreatIntelligence::Config.new
    config.database_url = "postgresql://example.org/fixture"
    config.storage = :postgresql
    expect { ThreatIntelligence::PostgresFeed.new(config, connector: -> { raise IOError }) }.to raise_error(IOError)
    store = double(lookup: nil)
    expect(store).to receive(:close)
    allow(ThreatIntelligence::PostgresFeed).to receive(:new).and_return(store)
    ThreatIntelligence.with_service(config: config) { |service| expect(service.analyze("::1").risk_level).to eq("unknown") }
  end
end
