# frozen_string_literal: true

require "tmpdir"
RSpec.describe("Local policy") do
  let(:config) { ThreatIntelligence::Config.new.tap { |c| c.offline = true } }

  it "canonicalizes entries and gives blocks precedence" do
    config.allowlist = ["Example.ORG.", "8.8.8.8", "BÜCHER.example"]
    config.blocklist = ["::ffff:8.8.8.8", "2001:0db8::1"]
    service = ThreatIntelligence::Service.new(config: config)
    expect(service.analyze("example.org")[:policy]).to(eq("allow"))
    expect(service.analyze("https://EXAMPLE.org./")[:policy]).to(eq("allow"))
    expect(service.analyze("xn--bcher-kva.example")[:policy]).to(eq("allow"))
    expect(service.analyze("8.8.8.8")[:policy]).to(eq("block"))
    expect(service.analyze("https://[2001:db8::1]/")[:policy]).to(eq("block"))
  ensure
    service&.close
  end
end

RSpec.describe("Network policies") do
  it "matches ranges, overlaps and mapped addresses with block precedence" do
    config = ThreatIntelligence::Config.new
    config.offline = true
    config.allowlist = ["192.0.2.0/24", "2001:db8::/32"]
    config.blocklist = ["::ffff:192.0.2.128/121", "2001:db8:1::/48"]
    ThreatIntelligence.with_service(config: config) do |service|
      expect(service.analyze("192.0.2.127")[:policy]).to(eq("allow"))
      expect(service.analyze("192.0.2.128")[:policy]).to(eq("block"))
      expect(service.analyze("https://[2001:db8:1::1]/")[:policy]).to(eq("block"))
      expect(service.analyze("192.0.3.1")[:policy]).to(be_nil)
    end
  end

  it "rejects invalid and misaligned network prefixes" do
    ["192.0.2.5/24", "192.0.2.0/33", "::/129", "host.test/8"].each do |value|
      expect { ThreatIntelligence::HostList.new([value]) }.to(raise_error(ArgumentError))
    end
  end

  it "matches a local network without generating an IP list" do
    Dir.mktmpdir do |dir|
      file = File.join(dir, "ranges.csv")
      File.write(file, "type,value\ncidr,2001:db8::/32\n")
      feed = ThreatIntelligence::LocalFeed.new([file])
      expect(feed.lookup(:ip, "2001:db8::5")).to(include(reputation_score: 0))
      expect(feed.lookup(:ip, "::1")).to(be_nil)
    end
  end
end
