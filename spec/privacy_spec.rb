# frozen_string_literal: true

RSpec.describe("Privacy") do
  let(:config) { ThreatIntelligence::Config.new }
  let(:service) { ThreatIntelligence::Service.new(config: config) }

  it "keeps internal domains and offline targets local" do
    expect(Resolv::DNS).not_to(receive(:new))
    expect(service.analyze("host.internal")[:is_private]).to(be(true))
    config.offline = true
    expect(service.analyze("example.org")[:reputation][:risk_level]).to(eq("unknown"))
  end

  it "removes fragments and query values from all results" do
    data = service.analyze("http://localhost.local/path?token=SECRET#SECRET")
    expect(data.to_json).not_to(include("SECRET"))
    expect(service.analyze("https://user:secret@example.org")).to(have_key(:error))
  end

  it "rejects bad limits and hides credentials" do
    config.redis_url = "redis://:secret@localhost"
    expect(config.inspect).not_to(include("secret"))
    config.timeout = 0
    expect { service }.to(raise_error(ArgumentError))
  end
end
