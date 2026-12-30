# frozen_string_literal: true

module ThreatIntelligence
  # Probe one selected provider with an explicitly approved fixture.
  class ProviderHealth
    def initialize(config)
      @config = config.dup
      @config.cache_store = :null
      @config.retries = 0
      @config.validate!
    end

    # Report only availability, latency and normalized status.
    def check(name, type, value)
      raise ArgumentError if @config.offline || !@config.enabled?(name) || value.bytesize > @config.max_input_bytes
      raise ArgumentError unless valid?(name, type, value)

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      data = Deadline.new(@config.analysis_timeout).call { lookup(name, type, value) }
      state = Evidence.new(name, data, max_age: @config.max_age).status
      ok = !data.empty? && !%w[failed disabled skipped].include?(state)
      { provider: name, verified_at: Time.now.utc.iso8601, success: ok, evidence_status: state,
        latency_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round(2) }
    end

    private

    def valid?(name, type, value)
      return value.match?(/\A[a-f0-9]{64}\z/) if type == :hash

      host = case type
      when :ip then Target.ip(value)&.to_s
      when :domain then value.downcase if Target.domain?(value)
      when :url
        uri = Target.url(value)
        return false unless uri && !uri.query && !uri.fragment && @config.privacy.permits_url?(uri, @config.provider_options.fetch(name, Hash.new))

        uri.hostname
      end
      return false unless host

      !Target.private_host?(host, @config) && !HostList.new(@config.allowlist + @config.blocklist).include?(host)
    end

    def lookup(name, type, value)
      case name
      when :virustotal
        vt = Clients::VirusTotal.new(config: @config)
        type == :hash ? vt.indicator(type, value) : vt.public_send("analyze_#{type}", value)
      when :abuseipdb
        raise ArgumentError unless type == :ip

        abuse = Clients::AbuseIPDB.new(config: @config)
        abuse.check_ip(value)
      else
        raise ArgumentError unless Clients::Feed::TYPES.key?(name)

        feed = Clients::Feed.new(config: @config, provider: name)
        feed.lookup(type, value)
      end
    ensure
      vt&.close
      abuse&.close
      feed&.close
    end
  end
end
