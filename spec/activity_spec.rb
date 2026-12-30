# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Activity) do
  it "records results, limits retention and omits provider payloads and URL secrets" do
    expect { described_class.new(limit: 0) }.to raise_error(ArgumentError)
    Dir.mktmpdir do |dir|
      [nil, File.join(dir, "activity.db")].each do |path|
        config = ThreatIntelligence::Config.new
        config.offline = true
        store = config.activity = described_class.new(limit: 2, path: path)
        ["::1", "https://example.org/SECRET?SECRET", "AS2"].each { |t| ThreatIntelligence.analyze(t, config: config) }
        store.recent.first.clear
        expect(store.recent.map { |r| r[:target] }).to eq(["2", "https://example.org/"])
        expect(store.recent.to_json).not_to include("SECRET")
        store.close
        next unless path

        reader = described_class.new(path: path)
        expect(reader.recent.size).to eq(2)
        reader.close
      end
    end
  end
end

RSpec.describe("Activity privacy boundaries") do
  it "filters unexpected URL records and rejects unbounded retention" do
    store = ThreatIntelligence::Activity.new
    result = ThreatIntelligence::Result.new(url: "invalid", providers: { mock: "SECRET" })
    expect(store.summary(result)[:target]).to be_nil
    expect(store.summary(result).to_json).not_to include("SECRET")
    expect { ThreatIntelligence::Activity.new(limit: 10_001) }.to raise_error(ArgumentError)
  end
end
