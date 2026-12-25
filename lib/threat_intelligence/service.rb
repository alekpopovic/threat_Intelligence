# frozen_string_literal: true

module ThreatIntelligence
  class Service
    def initialize(config: ThreatIntelligence.config)
      @config = config.validate!
      @vt = Clients::VirusTotal.new(config: config)
      @domain_checker = Checkers::DomainReputation.new(vt_client: @vt)
      @ip_checker = Checkers::IPReputation.new(vt_client: @vt, abuse_client: Clients::AbuseIPDB.new(config: config))
      @url_classifier = URLClassifier.new
    end

    def analyze(target)
      target = target.to_s.strip
      return { error: "Invalid input" } if target.bytesize > @config.max_input_bytes || !target.valid_encoding? || target.match?(/[[:cntrl:]]/)
      if Target.ip(target) || Target.domain?(target)
        target = target.downcase
        if @config.offline || Target.private_host?(target, @config)
          key = Target.ip(target) ? :ip : :domain
          return { key => target, is_private: Target.private_host?(target, @config), reputation: Reputation.summarize }
        end
      end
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
      local = @config.offline || Target.private_host?(host, @config)
      uri.fragment = nil
      vt = local || (uri.query && !@config.share_query) ? {} : @vt.analyze_url(uri.to_s)
      {
        url: Target.redact(uri),
        timestamp: Time.now.iso8601,
        classification: @url_classifier.classify(url),
        reputation: Reputation.summarize(vt[:reputation_score]),
        domain_reputation: local || address ? nil : @domain_checker.check(host),
        virustotal: vt,
      }
    end

    def bulk_analyze(targets, max_concurrency: 5)
      unless max_concurrency.is_a?(Integer) && max_concurrency.positive?
        raise ArgumentError, "Expected positive concurrency"
      end

      pool = Concurrent::FixedThreadPool.new(max_concurrency)
      promises = targets.map do |target|
        Concurrent::Promise.execute(executor: pool) { analyze(target) }
      end

      promises.map(&:value!)
    ensure
      pool&.shutdown
      pool&.wait_for_termination
    end
  end
end
