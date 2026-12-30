# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Delivery) do
  let(:url) { "https://collector.example.org/events" }
  let(:rows) { [{ url: "https://example.org/private?secret", status: "unknown" }] }
  let(:errors) { StringIO.new }

  def client(format, config = ThreatIntelligence::Config.new)
    described_class.new(endpoint: url, format: format, token: "credential", failures: errors, config: config)
  end

  it "bounds batches, removes private URL components and checks responses" do
    [:elastic, :opensearch, :splunk, :sentinel, :webhook].each do |format|
      sink = client(format)
      stub_request(:post, url).with { |request| !request.body.match?(/private|secret|credential/) }
        .to_return(body: '{"errors":false,"code":0}')
      expect(sink.deliver(rows)).to eq(1)
      expect(sink.inspect).not_to include("credential")
      sink.close
    end
    expect(ThreatIntelligence::EventExport.new.cef({ domain: "example.org" })).to start_with("CEF:0|")
    expect(ThreatIntelligence::EventExport.new.cef(rows.first, syslog: true)).to include("CEF:0|")
  end

  it "retries throttling and rejects partial success, oversize payloads and offline use" do
    sink = client(:elastic)
    stub_request(:post, url).to_return(status: 429, headers: { "Retry-After" => "0" }).then.to_return(body: '{"errors":true}')
    expect { sink.deliver(rows) }.to raise_error(ThreatIntelligence::Clients::HTTPError)
    expect(a_request(:post, url)).to have_been_made.twice
    expect { sink.deliver(rows, max_bytes: 1) }.to raise_error(ThreatIntelligence::Clients::HTTPError)
    expect(errors.string).not_to include("private")
    sink.close
    config = ThreatIntelligence::Config.new
    config.offline = true
    expect { client(:webhook, config).deliver(rows) }.to raise_error(ArgumentError)
  end
end

RSpec.describe("Delivery response boundaries") do
  it "refuses redirects, invalid destinations and failed collector acknowledgements" do
    sink = ThreatIntelligence::Delivery
    ["http://collector.test", "https://collector.test/?x=1", "not a uri"].each do |endpoint|
      expect { sink.new(endpoint: endpoint, format: :splunk, token: "fixture") }.to raise_error(ArgumentError)
    end
    url = "https://collector.test/ingest"
    stub_request(:post, url).to_return({ status: 302 }, { body: '{"code":1}' })
    client = sink.new(endpoint: url, format: :splunk, token: "fixture")
    2.times { expect { client.deliver([{ domain: "example.org" }]) }.to raise_error(ThreatIntelligence::Clients::HTTPError) }
    client.close
    expect(ThreatIntelligence::EventExport.new.cef({ domain: "a=b" })).to include("%3D")
  end
end
