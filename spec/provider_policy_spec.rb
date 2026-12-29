# frozen_string_literal: true

RSpec.describe("Provider controls") do
  let(:config) { ThreatIntelligence::Config.new }

  it "honors disabled flags even with keys" do
    config.virustotal_api_key = config.abuseipdb_api_key = "fixture"
    config.provider_options = [:virustotal, :abuseipdb, :greynoise].to_h { |name| [name, { enabled: false, key: "fixture" }] }
    config.cache_store = :memory
    expect(Net::HTTP).not_to(receive(:new))
    row = ThreatIntelligence.analyze("8.8.8.8", config: config)
    expect(row.dig(:reputation, :provider_statuses)).to(eq(virustotal: "disabled", abuseipdb: "disabled"))
    expect(ThreatIntelligence::CLI.send(:providers, config).values).to(all(be(false)))
  end
end
