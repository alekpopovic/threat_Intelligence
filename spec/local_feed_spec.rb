# frozen_string_literal: true

require "tmpdir"

RSpec.describe(ThreatIntelligence::LocalFeed) do
  it "merges formats, drops expired rows and looks up unredacted paths locally" do
    Dir.mktmpdir do |dir|
      files = %w[a.csv b.json c.jsonl].map { |file| File.join(dir, file) }
      File.write(files[0], "type,value,source\ndomain,Example.TEST.,ops\ndomain,example.test,ops\n")
      File.write(files[1], [{ type: "url", value: "https://example.test/PRIVATE" },
                            { type: "ip", value: "::1", expires_at: "2000-01-01T00:00:00Z" }].to_json)
      File.write(files[2], { type: "hash", value: "A" * 64, reputation_score: 15 }.to_json)
      config = ThreatIntelligence::Config.new
      config.offline = config.redact_paths = true
      config.local_feeds = files
      expect(described_class.new(files).size).to(eq(4))
      ThreatIntelligence.with_service(config: config) do |service|
        expect(service.analyze("example.test").providers[:local_feed][:sources]).to(eq(["ops"]))
        expect(service.analyze("::1").risk_level).to(eq("unknown"))
        expect(service.analyze("a" * 64).risk_score).to(eq(85))
        result = service.analyze("https://example.test/PRIVATE?token=123")
        expect(result).to(be_malicious)
        expect(result.to_json).not_to(include("PRIVATE"))
      end
      File.write(files[0], "type,value\nip,INVALID\n")
      expect { described_class.new(files) }.to(raise_error(ArgumentError, /Invalid local feed/))
    end
  end
end

RSpec.describe("Feed migration") do
  it "round-trips ASN evidence and its expiry across import and export" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "data.jsonl")
      File.write(path, { type: "asn", value: "AS123", expires_at: "2099-01-01T00:00:00Z" }.to_json)
      feed = ThreatIntelligence::LocalFeed.new([path])
      File.open(path, "w") { |io| feed.write_jsonl(io) }
      expect(ThreatIntelligence::LocalFeed.new([path]).lookup(:asn, "123")).to(include(reputation_score: 0))
      expect(JSON.parse(File.read(path))["expires_at"]).to(eq("2099-01-01T00:00:00Z"))
    end
  end
end

RSpec.describe("Atomic reload") do
  it "retains the old snapshot on a failed import" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "feed.csv")
      File.write(path, "type,value\ndomain,first.test\n")
      config = ThreatIntelligence::Config.new
      config.local_feeds = [path]
      config.offline = true
      ThreatIntelligence.with_service(config: config) do |s|
        File.write(path, "type,value\ninvalid,abc\n")
        expect { s.reload_local_feeds! }.to(raise_error(ArgumentError))
        expect(s.analyze("first.test")).to(be_malicious)
        File.write(path, "type,value\ndomain,second.test\n")
        expect(s.reload_local_feeds!).to(eq(1))
        expect(s.analyze("first.test")).not_to(be_malicious)
        expect(s.analyze("second.test")).to(be_malicious)
      end
    end
  end
end

RSpec.describe(ThreatIntelligence::FeedReader) do
  it "yields normalized records before reading the rest of a JSONL file" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "listing.jsonl")
      File.write(path, "{\"type\":\"domain\",\"value\":\"One.TEST\"}\ninvalid")
      records = described_class.new([path]).each
      expect(records.next.first(2)).to eq([:domain, "one.test"])
      expect { records.next }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Feed checksums") do
  it "reads verified snapshots and rejects missing or changed inputs on both backends" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "checked.csv")
      config = ThreatIntelligence::Config.new
      config.offline = true
      config.local_feeds = [path]
      config.database_path = ":memory:"
      [:memory, :sqlite].each do |storage|
        config.storage = storage
        File.write(path, "type,value\ndomain,one.test\n")
        config.feed_checksums = { path => Digest::SHA256.file(path).hexdigest }
        ThreatIntelligence.with_service(config: config) do |service|
          File.write(path, "type,value\ndomain,two.test\n")
          expect { service.reload_local_feeds! }.to raise_error(ArgumentError, /mismatch/)
          expect { service.reload_local_feeds!(["other.csv"]) }.to raise_error(ArgumentError, /Missing/)
          expect(service.analyze("one.test")).to be_malicious
        end
      end
    end
  end
end

RSpec.describe("Indicator attribution") do
  it "retains independent origins of overlapping evidence without publishing filenames" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "private.csv")
      File.write(path, "type,value,source,reputation_score\nip,192.0.2.2,a,10\ncidr,192.0.2.0/24,b,20\n")
      row = ThreatIntelligence::LocalFeed.new([path]).lookup(:ip, "192.0.2.2")
      expect(row[:provenance].map { |r| r.values_at(:source, :reputation_score) }).to contain_exactly(["a", 10], ["b", 20])
      expect(row.to_json).not_to include(path)
    end
  end
end

RSpec.describe("Local feed aging") do
  it "rejects boolean observation times instead of treating false as an undated observation" do
    row = { "type" => "asn", "value" => "23", "observed_at" => false }
    expect { ThreatIntelligence::FeedReader.new([]).parse(row, 0) }.to raise_error(ArgumentError)
  end

  it "expires old observations before taking the lowest reputation and applies the half-life" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "age.csv")
      now = Time.now.to_i
      header = "type,value,reputation_score,observed_at\n"
      File.write(path, header + "asn,23,0,2000-01-01T00:00:00Z\nasn,23,40,#{Time.at(now - 3600).utc.iso8601}\n")
      config = ThreatIntelligence::Config.new
      config.offline = true
      config.evidence_half_life = 3600
      config.local_feeds = [path]
      config.database_path = ":memory:"
      [:memory, :sqlite].each do |storage|
        config.storage = storage
        result = ThreatIntelligence.analyze("AS23", config: config)
        expect(result.risk_score).to eq(60)
        expect(result.explanation.first[:weight]).to be_within(0.01).of(0.5)
      end
      File.write(path, header + "asn,23,30,2099-01-01T00:00:00Z\n")
      expect { ThreatIntelligence::LocalFeed.new([path]) }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Streaming JSON arrays") do
  it "frames nested and escaped text while detecting invalid tails" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "array.json")
      obj = { "type" => "domain", "value" => "example.test", "extra" => [{ "text" => "é}\"{" }] }
      File.write(path, JSON.pretty_generate([obj, obj]))
      expect(ThreatIntelligence::FeedReader.new([path]).count).to eq(2)
      File.write(path, "[#{JSON.generate(obj)},")
      stream = ThreatIntelligence::FeedReader.new([path]).each
      expect(stream.next[1]).to eq("example.test")
      expect { stream.next }.to raise_error(ArgumentError)
      ["{}", "[{},]", "[{} {}]", "[]x", "[1]", "[{"].each do |text|
        File.write(path, text)
        expect { ThreatIntelligence::JSONArray.new(path).each { |_| nil } }.to raise_error(ArgumentError)
      end
    end
  end
end

RSpec.describe("Signed feeds") do
  it "accepts a pinned public key, rejects tampering and keeps the last verified snapshot" do
    Dir.mktmpdir do |dir|
      key = OpenSSL::PKey.generate_key("ED25519")
      path = File.join(dir, "feed.csv")
      File.write(path, "type,value\nasn,9\n")
      message = "threat-intelligence-feed-v1:#{Digest::SHA256.file(path).hexdigest}"
      File.binwrite("#{path}.sig", key.sign(nil, message))
      config = ThreatIntelligence::Config.new
      config.local_feeds = [path]
      config.offline = true
      config.feed_public_key = key.public_to_pem
      ThreatIntelligence.with_service(config: config) do |service|
        File.write(path, "type,value\nasn,10\n")
        expect { service.reload_local_feeds! }.to raise_error(ArgumentError, /signature/)
        expect(service.analyze("AS9")).to be_malicious
      end
      expect { ThreatIntelligence::FeedReader.verifier(key.private_to_pem) }.to raise_error(ArgumentError)
      expect { ThreatIntelligence::FeedReader.verifier("-----BEGIN PUBLIC KEY-----") }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Import budgets") do
  it "refuses an exceeded memory budget and limits oversized records" do
    config = ThreatIntelligence::Config.new
    config.import_memory_limit = -1
    expect { config.validate! }.to raise_error(ArgumentError)
    expect { ThreatIntelligence::FeedReader.new([], memory_limit: 1).count }.to raise_error(ArgumentError)
    Dir.mktmpdir do |dir|
      file = File.join(dir, "items.jsonl")
      File.write(file, " " * 1_048_577)
      expect { ThreatIntelligence::FeedReader.new([file], memory_limit: 2**40).count }.to raise_error(ArgumentError)
      File.write(file, '[{"type":"ip"}]')
      expect { ThreatIntelligence::JSONArray.new(file, limit: 4).each { |_| nil } }.to raise_error(ArgumentError)
    end
  end
end
