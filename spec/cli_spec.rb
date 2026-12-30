# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::CLI) do
  it "prints JSON for a single local IP" do
    expect { described_class.run(["check", "::1"]) }.to(output(/"threat_detected": null/).to_stdout)
  end

  it "counts unknown results and invalid inputs in the bulk JSON" do
    results = ThreatIntelligence::Service.new.bulk_analyze(["::1", "invalid"])
    report = JSON.parse(ThreatIntelligence::ReportGenerator.new.generate(results))
    expect(report["summary"]).to(include("unknown" => 1, "errors" => 1))
    expect(report["summary"].values.sum).to(eq(report["total_analyzed"]))
  end

  it "does not expose credentials" do
    allow(ThreatIntelligence.config).to(receive(:redis_url).and_return("redis://:secret@localhost"))
    expect { described_class.run(["config"]) }.not_to(output(/secret/).to_stdout)
  end
end

RSpec.describe("CLI input and formats") do
  it "reads CSV, preserves input order and refuses to overwrite existing files" do
    require "tmpdir"
    Dir.mktmpdir do |dir|
      input = File.join(dir, "items.csv")
      output = File.join(dir, "results.jsonl")
      File.write(input, "target\n::1\nAS123\n")
      args = ["bulk", "--offline", "--file", input, "--output", output]
      ThreatIntelligence::CLI.run(args.dup)
      expect(File.readlines(output).map { |line| JSON.parse(line)["asn"] }).to(eq([nil, "123"]))
      expect { ThreatIntelligence::CLI.run(args) }.to(raise_error(SystemExit))
    end
  end

  it "lists capabilities and diagnostic information" do
    %w[help providers doctor version].each do |cmd|
      expect { ThreatIntelligence::CLI.run([cmd]) }.to(output(/\S/).to_stdout)
    end
  end
end

RSpec.describe("CLI automation") do
  it "imports a network, explains a result on stderr and sets the threshold exit" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "local.csv")
      out = File.join(dir, "out.jsonl")
      File.write(path, "type,value\ncidr,192.0.2.0/24\n")
      expect { ThreatIntelligence::CLI.run(["feeds", "import", path, "--output", out]) }.to(output(/indicators/).to_stdout)
      args = ["check", "192.0.2.4", "--offline", "--feed", out, "--fail-on", "high",
              "--timeout", "1.5", "--explain", "--progress"]
      expect do
        expect { ThreatIntelligence::CLI.run(args) }.to(raise_error(SystemExit) { |e| expect(e.status).to(eq(3)) })
      end.to(output(/critical/).to_stdout.and(output(/local_feed.*Completed 1/m).to_stderr))
    end
  end

  it "refuses to clear a cache without confirmation" do
    expect(Redis).not_to(receive(:new))
    expect { ThreatIntelligence::CLI.run(["cache", "clear"]) }.to(raise_error(SystemExit))
  end
end

RSpec.describe("Administrative CLI") do
  it "removes only v4 evidence and preserves unrelated keys and quota windows" do
    config = ThreatIntelligence::Config.new
    config.redis_url = "redis://localhost"
    allow(ThreatIntelligence).to(receive(:config).and_return(config))
    cache_key = "threat_intelligence:v4:#{"a" * 64}"
    redis = double(close: nil, ping: "PONG")
    allow(Redis).to(receive(:new).and_return(redis))
    allow(redis).to(receive(:scan_each).with(match: "threat_intelligence:v4:*").and_return([cache_key, "threat_intelligence:v4:metadata"]))
    expect(redis).to(receive(:del).with(cache_key).once.and_return(1))
    expect { ThreatIntelligence::CLI.run(["cache", "stats"]) }.to(output(/redis_alive/).to_stdout)
    expect { ThreatIntelligence::CLI.run(["cache", "clear", "--yes"]) }.to(output(/"deleted":1/).to_stdout)
  end

  it "validates configuration and benchmarks offline" do
    expect { ThreatIntelligence::CLI.run(["config", "validate"]) }.to(output(/version/).to_stdout)
    expect { ThreatIntelligence::CLI.run(["benchmark"]) }.to(output(/rows_per_second/).to_stdout)
  end
end

RSpec.describe("Cache namespaces") do
  it "rejects glob syntax and refuses to delete keys from other tenants" do
    config = ThreatIntelligence::Config.new
    config.redis_url = "redis://localhost"
    config.redis_namespace = "*"
    expect { config.validate! }.to(raise_error(ArgumentError))
    config.redis_namespace = "app-A"
    allow(ThreatIntelligence).to(receive(:config).and_return(config))
    own = "app-A:v4:#{"1" * 64}"
    redis = double(close: nil)
    allow(Redis).to(receive(:new).and_return(redis))
    expect(redis).to(receive(:scan_each).with(match: "app-A:v4:*").and_return([own, own.sub("app-A", "app-B")]))
    expect(redis).to(receive(:del).once.with(own).and_return(1))
    expect { ThreatIntelligence::CLI.run(["cache", "clear", "--yes"]) }.to(output(/deleted/).to_stdout)
  end
end

RSpec.describe("CLI configuration") do
  it "supports safe settings files, explicit profiles and exit 4 for manual review" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "settings.yml")
      expect { ThreatIntelligence::CLI.run(["config", "init", file]) }.to(output(/created/).to_stdout)
      args = ["check", "::1", "--config", file, "--profile", "strict", "--fail-on-review"]
      expect do
        expect { ThreatIntelligence::CLI.run(args) }.to(raise_error(SystemExit) { |e| expect(e.status).to(eq(4)) })
      end.to(output(/requires_review/).to_stdout)
      expect { ThreatIntelligence::CLI.run(["feeds", "list", "--config", file]) }.to(output(/files/).to_stdout)
      File.write(file, "unknown_setting: true")
      expect { ThreatIntelligence::CLI.run(["config", "validate", "--config", file]) }.to(raise_error(SystemExit))
    end
  end

  it "checks configuration without a live request" do
    expect { ThreatIntelligence::CLI.run(["providers", "health"]) }.to(output(/"live_checked":false/).to_stdout)
    expect { ThreatIntelligence::CLI.run(["benchmark", "--iterations", "3"]) }.to(output(/"rows":3,/).to_stdout)
  end
end

RSpec.describe("Resumable JSONL") do
  it "recovers an interrupted tail, preserves exits and rejects changed inputs and edited reports" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "targets.txt")
      output = File.join(dir, "rows.jsonl")
      File.write(path, "::1\nAS99\n")
      args = ["bulk", "--file", path, "--offline", "--output", output, "--resume", "--fail-on-review"]
      run = ->(code) { expect { ThreatIntelligence::CLI.run(args.dup) }.to raise_error(SystemExit) { |e| expect(e.status).to eq(code) } }
      run.call(4)
      original = File.readlines(output)
      expect(original.size).to eq(2)
      journal = "#{output}.resume"
      File.write(journal, File.readlines(journal).first(2).join)
      File.write(output, original.first + "{")
      run.call(4)
      run.call(4)
      expect(File.readlines(output).size).to eq(2)
      File.write(path, "::1\n")
      run.call(1)
      File.write(path, "::1\nAS99\n")
      File.write(output, "{}\n")
      run.call(1)
    end
  end
end

RSpec.describe("Time estimates") do
  it "keeps ETA on stderr and ends at zero" do
    expect { ThreatIntelligence::CLI.run(%w[bulk ::1 AS99 --eta --offline]) }
      .to output(/total_analyzed/).to_stdout.and(output(/2\/2 .*ETA 0s/).to_stderr)
  end
end

RSpec.describe("Shell completions") do
  it "provides each supported shell with commands and flags" do
    %w[bash zsh fish].each do |shell|
      expect { ThreatIntelligence::CLI.run(["completion", shell]) }.to output(/bulk.*resume/m).to_stdout
    end
  end
end

RSpec.describe("Interactive setup") do
  it "writes a selected profile with safe defaults and refuses overwrite" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "config.yml")
      allow($stdin).to receive(:gets).and_return("\n", "y\n", "strict\n")
      expect { ThreatIntelligence::CLI.run(["config", "init", "--interactive", path]) }.to output(/created/).to_stdout
      expect(YAML.safe_load_file(path)).to include("profile" => "strict", "offline" => true, "redact_paths" => true)
      expect { ThreatIntelligence::CLI.run(["config", "init", path]) }.to raise_error(SystemExit)
    end
  end
end

RSpec.describe("Offline local search") do
  it "searches networks and exact indicators without contacting providers" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "local.csv")
      File.write(file, "type,value\ncidr,192.0.2.0/24\n")
      expect(Resolv::DNS).not_to receive(:new)
      expect { ThreatIntelligence::CLI.run(["feeds", "lookup", "192.0.2.50", file]) }.to output(/"matched":true/).to_stdout
      expect { ThreatIntelligence::CLI.run(["feeds", "lookup", "example.org", file]) }.to output(/"matched":false/).to_stdout
      expect { ThreatIntelligence::CLI.run(["feeds", "lookup", "invalid", file]) }.to raise_error(SystemExit)
      expect { ThreatIntelligence::CLI.run(["feeds", "lookup"]) }.to raise_error(SystemExit)
    end
  end
end

RSpec.describe("CLI history") do
  it "requires an environment key and emits only the selected history" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "history.db")
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with("TI_HISTORY_KEY").and_return("k" * 32)
      expect { ThreatIntelligence::CLI.run(["check", "::1", "--offline", "--history", path]) }.to output(/unknown/).to_stdout
      expect { ThreatIntelligence::CLI.run(["history", "::1", "--history", path]) }.to output(/verdict/).to_stdout
      expect { ThreatIntelligence::CLI.run(["history", "AS99", "--history", path]) }.to output("[]\n").to_stdout
      expect { ThreatIntelligence::CLI.run(["history", "AS99"]) }.to raise_error(SystemExit)
    end
  end
end

RSpec.describe("Configuration environments") do
  it "merges the selected profile and preserves explicit flags" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "config.yml")
      File.write(path, "offline: true\nenvironments:\n  build:\n    profile: strict\n    redact_paths: false\n")
      args = ["check", "https://example.test/SECRET", "--environment", "build", "--config", path, "--redact-paths"]
      expect { ThreatIntelligence::CLI.run(args) }.to output(/strict/).to_stdout
      expect { ThreatIntelligence::CLI.run(["config", "--environment", "invalid", "--config", path]) }.to raise_error(SystemExit)
      expect { ThreatIntelligence::CLI.run(["config", "--environment", "build"]) }.to raise_error(SystemExit)
      File.write(path, "environments: invalid")
      expect { ThreatIntelligence::CLI.run(["config", "--config", path]) }.to raise_error(SystemExit)
    end
  end
end

RSpec.describe("CLI storage failures") do
  it "fails cleanly on a corrupt history file and leaves it untouched" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "private.db")
      File.write(path, "not a database")
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with("TI_HISTORY_KEY").and_return("k" * 32)
      expect { ThreatIntelligence::CLI.run(["history", "::1", "--history", path]) }
        .to raise_error(SystemExit) { |e| expect(e.status).to eq(1) }
        .and output("Unable to use SQLite database. Check permissions and integrity.\n").to_stderr
      expect(File.read(path)).to eq("not a database")
    end
  end

  it "checks file types before consuming the configured feed list" do
    Tempfile.create do |file|
      file.write("local_feeds: false\n")
      file.flush
      expect { ThreatIntelligence::CLI.run(["feeds", "stats", "--config", file.path]) }.to raise_error(SystemExit)
    end
  end
end
