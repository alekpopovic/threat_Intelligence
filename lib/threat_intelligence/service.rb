# frozen_string_literal: true

module ThreatIntelligence
  class Service
    def initialize
      @domain_checker = Checkers::DomainReputation.new
      @ip_checker = Checkers::IPReputation.new
      @vt = Clients::VirusTotal.new
      @url_classifier = URLClassifier.new
    end

    def analyze(target)
      target = target.to_s.strip
      return @ip_checker.check(target) if Target.ip(target)
      return analyze_url(target) if target.match?(%r{\Ahttps?://}i)
      return @domain_checker.check(target) if Target.domain?(target)

      { error: "Unable to determine target type" }
    end

    def analyze_url(url)
      uri = Target.url(url)
      return { error: "Invalid HTTP(S) URL" } unless uri

      host = uri.hostname.downcase
      address = Target.ip(host)
      local = address && Target.local?(address)
      vt = local ? {} : @vt.analyze_url(url)
      {
        url: url,
        timestamp: Time.now.iso8601,
        classification: @url_classifier.classify(url),
        reputation: Reputation.summarize(vt[:reputation_score]),
        domain_reputation: address ? nil : @domain_checker.check(host),
        virustotal: vt,
      }
    end

    def bulk_analyze(targets, max_concurrency: 5)
      pool = Concurrent::FixedThreadPool.new(max_concurrency)
      promises = targets.map do |target|
        Concurrent::Promise.execute(executor: pool) { analyze(target) }
      end

      results = promises.map(&:value)
      pool.shutdown
      pool.wait_for_termination

      results
    end
  end
end
