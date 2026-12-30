# frozen_string_literal: true

require "tmpdir"

RSpec.describe(ThreatIntelligence::SQLiteFeed) do
  it "keeps a consistent snapshot through failed and successful replacements" do
    Dir.mktmpdir do |dir|
      config = ThreatIntelligence::Config.new
      config.offline = true
      config.storage = :sqlite
      config.database_path = File.join(dir, "snapshot.db")
      input = File.join(dir, "items.csv")
      config.local_feeds = [input]
      File.write(input, "type,value\ncidr,192.0.2.0/24\ncidr,2001:db8::/32\n")
      ThreatIntelligence.with_service(config: config) do |service|
        expect(service.analyze("192.0.2.4")).to(be_malicious)
        File.write(input, "type,value\nunknown,invalid\n")
        expect { service.reload_local_feeds! }.to(raise_error(ArgumentError))
        expect(service.analyze("2001:db8::1")).to(be_malicious)
        File.write(input, "type,value\ndomain,example.test\n")
        expect(service.reload_local_feeds!).to(eq(1))
        expect(service.analyze("192.0.2.4")).not_to(be_malicious)
      end
      config.local_feeds = []
      expect(ThreatIntelligence.analyze("example.test", config: config)).to(be_malicious)
      expect { described_class.new(":memory:", ["unknown.extension"]) }.to(raise_error(ArgumentError))
    end
  end

  it "rejects invalid IP input without querying ranges and tolerates repeated close" do
    store = described_class.new(":memory:", [])
    expect(store.lookup(:ip, "invalid")).to(be_nil)
    2.times { store.close }
  end
end

RSpec.describe("Storage failures") do
  it "tolerates cache write failures and forwards deletes" do
    config = ThreatIntelligence::Config.new
    store = double(read: nil)
    config.cache_store = store
    allow(store).to(receive(:write).and_raise(IOError))
    expect(store).to(receive(:delete).with("key"))
    expect(ThreatIntelligence.logger).to(receive(:warn))
    cache = ThreatIntelligence::Cache.new(config: config)
    cache.set("key", {})
    cache.delete("key")
    config.cache_store = :null
    expect(ThreatIntelligence::Cache.new(config: config).delete("key")).to(be_nil)
  end
end

RSpec.describe("SQLite streaming") do
  it "deduplicates while importing multiple records per key" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "list.csv")
      File.write(path, "type,value,source\ndomain,example.test,a\ndomain,example.test,b\ndomain,example.test,a\n")
      store = ThreatIntelligence::SQLiteFeed.new(":memory:", [])
      expect(store.replace([path])).to eq(1)
      expect(store.lookup(:domain, "example.test")[:sources]).to contain_exactly("a", "b")
      store.close
    end
  end
end

RSpec.describe("Incremental feed changes") do
  it "removes only the requested source, ignores duplicates and rolls back a failed batch" do
    Dir.mktmpdir do |dir|
      config = ThreatIntelligence::Config.new
      config.offline = true
      config.storage = :sqlite
      config.database_path = ":memory:"
      path = File.join(dir, "delta.csv")
      header = "type,value,source\n"
      entry = "cidr,192.0.2.0/24,"
      File.write(path, header + entry + "a\n" + entry + "b\n")
      ThreatIntelligence.with_service(config: config) do |service|
        expect(service.update_local_feeds!(add: [path])).to eq(2)
        expect(service.update_local_feeds!(add: [path])).to eq(0)
        File.write(path, header + entry + "a\n")
        expect { service.update_local_feeds!(remove: [path], add: ["bad.ext"]) }.to raise_error(ArgumentError)
        expect(service.update_local_feeds!(remove: [path])).to eq(1)
        expect(service.analyze("192.0.2.9").providers.dig(:local_feed, :sources)).to eq(["b"])
      end
    end
  end
end

RSpec.describe("Feed allocations") do
  it "shares source identifiers without allowing callers to edit them" do
    reader = ThreatIntelligence::FeedReader.new([])
    row = { "type" => "asn", "value" => "23" }
    first, second = Array.new(2) { reader.parse(row, 0).last.fetch(:source) }
    expect(first).to equal(second)
    expect(first).to be_frozen
  end
end

RSpec.describe("Checkpointed replacements") do
  it "survives a process restart, verifies content and leaves the previous data readable" do
    Dir.mktmpdir do |dir|
      db = File.join(dir, "feed.db")
      path = File.join(dir, "items.csv")
      File.write(path, "type,value\nasn,1\n")
      store = ThreatIntelligence::SQLiteFeed.new(db, [path])
      data = "type,value\ncidr,192.0.2.0/24\nasn,2\nasn,3\n"
      File.write(path, data)
      expect { store.resume_import([path], batch_size: 2) { raise "stop" } }.to raise_error("stop")
      store.close
      store = ThreatIntelligence::SQLiteFeed.new(db, [])
      expect(store.lookup(:asn, "1")).not_to be_nil
      File.write(path, data + "asn,4\n")
      expect { store.resume_import([path]) }.to raise_error(ArgumentError)
      File.write(path, data)
      positions = []
      expect(store.resume_import([path], batch_size: 1) { |n| positions << n }).to eq(3)
      expect(positions).to eq([3])
      expect(store.lookup(:ip, "192.0.2.9")).not_to be_nil
      expect(store.lookup(:asn, "1")).to be_nil
      expect { store.resume_import([], batch_size: 0) }.to raise_error(ArgumentError)
      store.close
    end
  end
end

RSpec.describe("Concurrent SQLite access") do
  it "exposes only committed source sets across two independent connections" do
    Dir.mktmpdir do |dir|
      db = File.join(dir, "shared.db")
      files = %w[old new].map do |source|
        path = File.join(dir, "#{source}.csv")
        File.write(path, "type,value,source\nasn,1,#{source}\nasn,1,shared\n")
        path
      end
      writer = ThreatIntelligence::SQLiteFeed.new(db, [files.first])
      reader = ThreatIntelligence::SQLiteFeed.new(db, [])
      SQLite3::Database.new(db, readonly: true) do |connection|
        expect(connection.get_first_value("PRAGMA journal_mode")).to eq("wal")
      end
      read = -> { reader.lookup(:asn, "1").fetch(:sources).sort }
      progress = []
      writer.resume_import([files.last], batch_size: 1) { progress << Thread.new { read.call }.value }
      expect(progress).to eq([%w[old shared], %w[old shared]])
      expect(read.call).to eq(%w[new shared])
      snapshots = Thread.new { Array.new(100) { read.call } }
      10.times { |i| writer.replace([files[i % 2]]) }
      expect(snapshots.value.uniq - [%w[old shared], %w[new shared]]).to be_empty
      writer.close
      reader.close
    end
  end
end

RSpec.describe("SQLite expiry maintenance") do
  it "removes expired records on open, retains undated entries and supports repeated cleanup" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "feed.csv")
      db = File.join(dir, "items.db")
      File.write(path, "type,value,expires_at\nasn,1,2000-01-01T00:00:00Z\nasn,2,\n")
      store = ThreatIntelligence::SQLiteFeed.new(db, [path])
      expect(store.prune_expired!).to eq(0)
      store.replace([path])
      expect(store.prune_expired!).to eq(1)
      expect(store.lookup(:asn, "2")).not_to be_nil
      store.close
    end
  end
end

RSpec.describe("Feed database recovery") do
  it "rebuilds from verified sources and never overwrites the damaged file" do
    Dir.mktmpdir do |dir|
      bad = File.join(dir, "broken.db")
      fresh = File.join(dir, "fresh.db")
      path = File.join(dir, "source.csv")
      File.write(bad, "damaged")
      File.write(path, "type,value\nasn,123\n")
      feed = ThreatIntelligence::SQLiteFeed
      expect(feed.healthy?(bad)).to be(false)
      expect(feed.healthy?(fresh)).to be(false)
      expect { feed.rebuild(bad, [path]) }.to raise_error(Errno::EEXIST)
      expect(File.read(bad)).to eq("damaged")
      expect { feed.rebuild(fresh, [path], checksums: { path => "bad" }) }.to raise_error(ArgumentError)
      expect(File.exist?(fresh)).to be(false)
      expect(feed.rebuild(fresh, [path])).to eq(fresh)
      expect(feed.healthy?(fresh)).to be(true)
      expect { feed.rebuild(fresh, []) }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Read-only SQLite feed") do
  before { require "sqlite3" }

  it "avoids startup migration, refuses writes and observes committed changes" do
    Dir.mktmpdir do |dir|
      config = ThreatIntelligence::Config.new
      config.storage = :sqlite_readonly
      config.offline = true
      path = config.database_path = File.join(dir, "read.db")
      feed = ThreatIntelligence::SQLiteFeed
      expect { feed.new(path, [], read_only: true) }.to raise_error(ArgumentError)
      expect(File.exist?(path)).to be(false)
      SQLite3::Database.new(path).close
      expect { feed.new(path, [], read_only: true) }.to raise_error(ArgumentError)
      csv = File.join(dir, "feed.csv")
      File.write(csv, "type,value\ndomain,example.org\n")
      writer = feed.new(path, [])
      reader = feed.new(path, [], read_only: true)
      expect(reader.lookup(:domain, "example.org")).to be_nil
      writer.replace([csv])
      expect(reader.lookup(:domain, "example.org")).to include(matched: true)
      expect { reader.replace([csv]) }.to raise_error(ArgumentError)
      expect { reader.update }.to raise_error(ArgumentError)
      expect { reader.prune_expired! }.to raise_error(ArgumentError)
      expect { reader.resume_import([csv]) }.to raise_error(ArgumentError)
      expect(ThreatIntelligence.analyze("example.org", config: config)).to be_malicious
      config.local_feeds = [csv]
      expect { config.validate! }.to raise_error(ArgumentError)
    ensure
      reader&.close
      writer&.close
    end
  end
end
