# frozen_string_literal: true

RSpec.describe("Service configuration and lifecycle") do
  let(:config) { ThreatIntelligence::Config.new }

  it "isolates nested settings while preserving caller-owned adapters" do
    config.offline = true
    config.observer = ThreatIntelligence::Metrics.new
    config.provider_options[:otx] = { enabled: true, key: +"fixture" }
    config.brands = [+"orbit"]
    snapshot = config.snapshot
    config.provider_options[:otx][:key].replace("new")
    config.brands.first.replace("another")
    config.redact_paths = true
    expect(snapshot.provider_options[:otx][:key]).to eq("fixture")
    expect(snapshot.observer).to equal(config.observer)
    expect(snapshot.brands).to eq(["orbit"])
    expect(snapshot.redact_paths).to be(false)
    expect { snapshot.offline = false }.to raise_error(FrozenError)
    expect { snapshot.share_path = false }.to raise_error(FrozenError)
    expect { snapshot.brands << "new" }.to raise_error(FrozenError)
    expect { snapshot.provider_options[:otx].clear }.to raise_error(FrozenError)
  end

  it "retains offline mode when the original settings are relaxed" do
    config.offline = true
    expect(Resolv::DNS).not_to receive(:new)
    ThreatIntelligence.with_service(config: config) do |service|
      config.offline = false
      expect(service.analyze("example.org").providers).to be_empty
    end
  end

  it "streams in order and closes the registry on early exit or failure" do
    config.offline = true
    input = ["::1", "AS1"]
    expect(ThreatIntelligence.each_result(input, config: config).map(&:risk_level)).to eq(%w[unknown unknown])
    registry = ThreatIntelligence::Registry.new
    expect(registry).to receive(:close).twice
    ThreatIntelligence.each_result(input, registry: registry, config: config) { break }
    expect { ThreatIntelligence.each_result(input, registry: registry, config: config) { raise IOError } }.to raise_error(IOError)
  end
end

RSpec.describe("Streaming command compatibility") do
  it "resumes extended rows without duplication and preserves review exit codes" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "targets.txt")
      output = File.join(dir, "results.jsonl")
      File.write(file, "https://shop1234.example.org/\n")
      flags = ["bulk", "--offline", "--extended", "--expanded-warnings", "--resume", "--fail-on-review", "--file", file, "--output", output]
      2.times do
        expect { ThreatIntelligence::CLI.run(flags.dup) }.to raise_error(SystemExit) { |e| expect(e.status).to eq(4) }
      end
      expect(File.readlines(output).size).to eq(1)
      expect(JSON.parse(File.read(output))["verdict"]).to eq("suspicious")
    end
  end
end
