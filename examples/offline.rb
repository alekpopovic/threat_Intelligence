# frozen_string_literal: true

require "threat_intelligence"

config = ThreatIntelligence::Config.new
config.offline = true
config.brands = ["example"]
service = ThreatIntelligence::Service.new(config: config)
begin
  service.each_result(["https://examp1e.org", "::1"]) do |result|
    puts ThreatIntelligence::ReportGenerator.new.generate(result, format: :jsonl)
  end
ensure
  service.close
end
