# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::PostgresFeed) do
  it "binds values, normalizes networks and closes pooled connections" do
    config = ThreatIntelligence::Config.new
    config.database_url = "postgresql://example.org/fixture"
    config.storage = :postgresql
    connection = double
    allow(connection).to receive(:transaction).and_yield
    allow(connection).to receive(:exec).and_return(double(getvalue: "2"))
    allow(connection).to receive(:exec_params).and_return(double(cmd_tuples: 1, values: [["feed", "0", nil, nil]]))
    expect(connection).to receive(:close)
    store = described_class.new(config.validate!, connector: -> { connection })
    expect(store.inspect).not_to include("example.org")
    Tempfile.create(["feed", ".csv"]) do |file|
      file.write("type,value\ncidr,192.0.2.0/24\ndomain,example.test\n")
      file.flush
      expect(store.replace([file.path])).to eq(2)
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
