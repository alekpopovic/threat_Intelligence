# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Integrations) do
  let(:item) { { "id" => 2, "kind" => "alert", "priority" => "high", "status" => "new", "target" => "PRIVATE" } }

  it "routes only allowlisted incident fields to explicitly selected handlers" do
    [:slack, :email, :teams, :jira, :servicenow, :webhook].each do |channel|
      adapter = described_class.new(channel => ->(message) { JSON.generate(message) })
      expect(adapter.notify(channel, item, project: "SOC")).not_to include("PRIVATE")
      expect(adapter.inspect).not_to include("Proc")
    end
    expect { described_class.new.notify(:jira, item) }.to raise_error(ArgumentError)
    expect { described_class.new.notify(:unknown, item) }.to raise_error(ArgumentError)
  end

  it "archives redacted summaries with a hard size limit" do
    settings = ThreatIntelligence::Config.new
    settings.offline = true
    settings.blocklist = ["bad.example.org"]
    rows = ["http://example.org/login/PRIVATE?PRIVATE", "bad.example.org"].map { |t| ThreatIntelligence.analyze(t, config: settings) }
    client = double
    expect(client).to receive(:put_object).twice do |**args|
      data = args.fetch(:body).read
      expect(data).not_to include("PRIVATE")
      expect(args[:key]).to include(Digest::SHA256.hexdigest(data))
      expect(data.lines.size).to eq(2)
    end
    %w[ecs ocsf].each { |format| subject.archive(rows, client: client, bucket: "testing", format: format) }
    expect { subject.archive(rows, client: client, bucket: "testing", max_bytes: 1) }.to raise_error(ArgumentError)
    expect { subject.archive(rows, client: client, bucket: "testing", format: "bad") }.to raise_error(ArgumentError)
    expect(ThreatIntelligence::EventExport.new.mapping({ at: Time.now.utc.iso8601 }, "ecs")[:event][:id].length).to eq(64)
  end
end
