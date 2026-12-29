# frozen_string_literal: true

require "threat_intelligence"

config = ThreatIntelligence::Config.new
config.provider_options = {}
engine = ThreatIntelligence::ScoringEngine.new(config)
one = { virustotal: { reputation_score: 90 } }
cases = {
  single: one,
  context: one.merge(otx: { pulse_count: 4 }),
  disabled: one.merge(abuseipdb: { error: "API key not configured", status: "disabled" }),
  timeout: one.merge(abuseipdb: { error: "Timeout" }),
  conflict: one.merge(abuseipdb: { abuse_confidence_score: 100 }),
  expired: { virustotal: { reputation_score: 100, last_analysis_date: 1 } },
  unmatched: { threatfox: { matched: false } },
  empty: {},
}
[0, 19, 20, 49, 50, 79, 80, 100].each { |n| cases[n] = { fixture: { reputation_score: n } } }
cases.each do |label, sources|
  rep = engine.evaluate(sources)
  puts JSON.generate([label, *rep.values_at(:overall_score, :risk_level, :status, :confidence)])
end
