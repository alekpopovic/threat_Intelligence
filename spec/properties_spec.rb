# frozen_string_literal: true

RSpec.describe("Generated invariants") do
  let(:random) { Random.new(12_030) }

  it "preserves score bounds and scoring equivalence under provider reordering" do
    engine = ThreatIntelligence::ScoringEngine.new(ThreatIntelligence::Config.new)
    200.times do
      scores = Array.new(random.rand(1..12)) { random.rand(0..100) }
      providers = scores.each_with_index.to_h { |score, i| [:"source_#{i}", { reputation_score: score }] }
      result = engine.evaluate(providers)
      expect(result[:overall_score]).to(be_between(scores.min, scores.max))
      expect(result[:risk_score] + result[:overall_score]).to(be_within(0.0001).of(100))
      reversed = engine.evaluate(providers.to_a.reverse.to_h)
      keys = [:risk_score, :risk_level, :confidence, :coverage, :status]
      expect(reversed.slice(*keys)).to(eq(result.slice(*keys)))
    end
  end

  it "agrees with a linear network search for random overlapping prefixes" do
    [32, 128].each do |bits|
      family = bits == 32 ? Socket::AF_INET : Socket::AF_INET6
      index = ThreatIntelligence::NetworkIndex.new
      ranges = Array.new(80) { IPAddr.new(random.rand(1 << bits), family).mask(random.rand(0..bits)) }.uniq
      ranges.each_with_index { |range, i| index.add(range, i) }
      100.times do
        ip = IPAddr.new(random.rand(1 << bits), family)
        expected = ranges.each_index.select { |i| ranges[i].include?(ip) }
        expect(index.matches(ip).sort).to(eq(expected))
      end
    end
  end

  it "round-trips arbitrary control-free query and fragment secrets without leaking them" do
    config = ThreatIntelligence::Config.new
    config.offline = config.redact_paths = true
    ThreatIntelligence.with_service(config: config) do |service|
      60.times do
        secret = random.bytes(16).unpack1("H*")
        result = service.analyze("https://example.test/#{secret}?q=#{secret}##{secret}")
        expect(result[:url]).to(eq("https://example.test/"))
        expect(JSON.generate(result)).not_to(include(secret))
      end
    end
  end
end
