# frozen_string_literal: true

RSpec.describe(ThreatIntelligence) do
  it "has a version number" do
    expect(ThreatIntelligence::VERSION).not_to(be(nil))
  end

  it "loads the service and rejects invalid input" do
    expect(ThreatIntelligence::Service.new.analyze("")).to(have_key(:error))
  end
end
