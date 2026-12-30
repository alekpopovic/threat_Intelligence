# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::FeedManager) do
  it "previews, verifies, prunes and restores versions without overwriting a valid snapshot on failure" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "source.csv")
      root = File.join(dir, "versions")
      File.write(path, "type,value,observed_at,expires_at\nasn,1,,\nasn,2,,2020-01-01T00:00:00Z\nasn,3,2020-01-01T00:00:00Z,\n")
      manager = described_class.new(root)
      cli = ThreatIntelligence::CLI
      expect { cli.run(["feeds", "update", root, path, "--dry-run"]) }.to output(/"stale":1/).to_stdout
      expect(Dir.exist?(root)).to be(false)
      original = manager.update([path])
      expect(original).to include(active: 1, stale: 1, expired: 1)
      expect { cli.run(["feeds", "verify", root]) }.to output(/"active":1/).to_stdout
      expect { cli.run(["feeds", "prune", root]) }.to output(/"expired":0/).to_stdout
      expect { cli.run(["feeds", "rollback", root, original[:version]]) }.to output(/"expired":1/).to_stdout
      File.write(path, "bad")
      expect { manager.update([path]) }.to raise_error(ArgumentError)
      expect(manager.status).to eq(original)
      File.write(File.join(root, "current.jsonl"), "invalid")
      expect { manager.status }.to raise_error(ArgumentError)
    end
  end
end
