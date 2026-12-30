# frozen_string_literal: true

require "tmpdir"
require "stringio"

RSpec.describe("CLI boundaries") do
  def invalid(*args)
    expect { ThreatIntelligence::CLI.run(args) }.to raise_error(SystemExit) { |e| expect(e.status).to eq(1) }
  end

  it "validates shell names, input type and interrupted setup" do
    invalid("completion")
    invalid("completion", "unsupported")
    invalid("bulk", "--file", "-", "--eta")
    invalid("check", "::1", "--resume", "--offline")
    invalid("check", "--config")
    invalid("config", "init", "one", "two")
    allow($stdin).to receive(:gets).and_return(nil, "y", "n", nil, "", "", "wrong")
    3.times { invalid("config", "init", "--interactive") }
  end

  it "handles file-based timing and saved settings for resumable reports" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "settings.yml")
      allow($stdin).to receive(:gets).and_return("", "", "")
      expect { ThreatIntelligence::CLI.run(["config", "init", "--interactive", path]) }.to output(/created/).to_stdout
      ["items.csv", "items.txt"].each do |name|
        input = File.join(dir, name)
        File.write(input, (name.end_with?(".csv") ? "target\n" : "") + "::1\n")
        args = ["bulk", "--config", path, "--file", input, "--eta", "--output", "#{input}.jsonl", "--resume"]
        expect { ThreatIntelligence::CLI.run(args.dup) }.to output(/ETA/).to_stderr
        expect { ThreatIntelligence::CLI.run(args.dup) }.not_to raise_error
      end
    end
  end

  it "rejects existing output, concurrent writers and unexpected trailing data" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "rows.jsonl")
      open_log = -> { ThreatIntelligence::Resume.new(path, "id") }
      writer = open_log.call
      expect { open_log.call }.to raise_error(ArgumentError)
      writer.close
      File.write(path, "unexpected\nextra\n")
      expect { open_log.call }.to raise_error(ArgumentError)
      File.unlink("#{path}.resume")
      expect { open_log.call }.to raise_error(ArgumentError)
    end
  end
end

RSpec.describe("Invalid exchange data") do
  it "rejects malformed objects and skips files without supported digests" do
    parse = lambda do |object|
      bundle = { "type" => "bundle", "objects" => [object] }
      ThreatIntelligence::STIX.import(bundle, StringIO.new, source: "ops", reputation_score: 0)
    end
    file = { "spec_version" => "2.1", "type" => "file" }
    expect(parse.call(file)).to eq(0)
    expect(parse.call(file.merge("hashes" => {}))).to eq(0)
    [nil, file.merge("hashes" => { "MD5" => "short" }), file.merge("type" => "autonomous-system"),
     file.merge("type" => "ipv6-addr", "value" => "192.0.2.1")].each do |item|
      expect { parse.call(item) }.to raise_error(ArgumentError)
    end
    expect { ThreatIntelligence::STIX.import({}, StringIO.new, source: "ops", reputation_score: 0) }.to raise_error(ArgumentError)
  end

  it "validates tokens, page limits and envelopes" do
    endpoint = "https://example.test/objects/"
    expect { ThreatIntelligence::TAXII.new(endpoint: endpoint, token: "bad\n") }.to raise_error(ArgumentError)
    client = ThreatIntelligence::TAXII.new(endpoint: endpoint)
    expect { client.each_bundle(max_pages: 0).to_a }.to raise_error(ArgumentError)
    stub_request(:get, endpoint).to_return(body: '{"objects":true}')
    expect { client.each_bundle.to_a }.to raise_error(ThreatIntelligence::Clients::InvalidResponseError)
  ensure
    client&.close
  end
end
