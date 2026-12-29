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
