# frozen_string_literal: true

if ENV["TI_TEST_REDIS"]
  RSpec.describe("Redis integration") do
    it "persists values across clients and enforces one shared quota window" do
      config = ThreatIntelligence::Config.new
      config.redis_url = ENV.fetch("TI_TEST_REDIS")
      key = SecureRandom.uuid
      first = ThreatIntelligence::Cache.new(config: config)
      second = ThreatIntelligence::Cache.new(config: config)
      first.set_many({ key => { score: 80 } })
      expect(second.get_many([key, "absent-#{key}"])).to eq([{ score: 80 }, nil])
      expect(second.get(key)).to(eq(score: 80))
      first.delete(key)
      expect(second.get(key)).to(be_nil)
      limiters = Array.new(2) { ThreatIntelligence::DistributedLimiter.new(config.redis_url, key, 2) }
      limiters.each(&:wait_if_needed)
      redis = Redis.new(url: config.redis_url)
      expect(redis.zcard("threat_intelligence:quota:#{key}")).to(eq(2))
      expect(redis.pttl("threat_intelligence:quota:#{key}")).to(be_between(1, 60_000))
    ensure
      limiters&.each(&:close)
      first&.close
      second&.close
      redis&.close
    end
  end
end
