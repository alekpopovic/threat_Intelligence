# frozen_string_literal: true

module ThreatIntelligence
  # A mountable, token-authenticated Rack application. No listener is started.
  class API
    def initialize(token:, config: nil, per_minute: 60)
      raise ArgumentError unless token.match?(/\A[!-~]{32,512}\z/) && per_minute.positive?

      @token = "Bearer #{token}".freeze
      config = config ? config.dup : Config.new.tap { |c| c.offline = true }
      if config.storage == :sqlite
        config.storage = :sqlite_readonly
        config.local_feeds = []
      end
      config.redact_paths = true
      config.share_path = config.share_query = false
      config.analysis_timeout ||= 10
      config.observer = @metrics = Metrics.new
      @config = config.snapshot
      @service = Service.new(config: @config)
      @mutex = Mutex.new
      @limit = per_minute
      @requests = Array.new
    end

    # Avoid exposing secrets in object inspection.
    def inspect
      "#<ThreatIntelligence::API>"
    end

    # Release the shared service when the host stops.
    def close
      @service.close
    end

    # Respond with a JSON document without caching or echoing request bodies.
    def call(env)
      return reply(401, error: "Unauthorized") unless OpenSSL.secure_compare(@token, env["HTTP_AUTHORIZATION"].to_s)
      return reply(429, error: "Rate limit exceeded") unless permitted?

      path = env["PATH_INFO"]
      if env["REQUEST_METHOD"] == "GET"
        case path
        when "/api/v1/health" then return reply(200, status: "ok", offline: @config.offline)
        when "/api/v1/version" then return reply(200, version: VERSION)
        when "/api/v1/metrics" then return reply(200, @metrics.snapshot)
        when "/api/v1/providers"
          names = [:virustotal, :abuseipdb] + Clients::Feed::TYPES.keys
          return reply(200, names.to_h { |name| [name, @config.enabled?(name)] })
        end
      end
      bulk = path == "/api/v1/bulk"
      return reply(404, error: "Unknown route") unless env["REQUEST_METHOD"] == "POST" && (bulk || path == "/api/v1/analyze")
      return reply(415, error: "Expected JSON") unless env["CONTENT_TYPE"].to_s.split(";").first == "application/json"

      body = env.fetch("rack.input").read(65_537).to_s
      return reply(413, error: "Request too large") if body.bytesize > 65_536

      data = JSON.parse(body, max_nesting: 5)
      raise ArgumentError unless data.is_a?(Hash)

      targets = bulk ? data["targets"] : [data["target"]]
      unless targets.is_a?(Array) && targets.size.between?(1, 100) && targets.all? { |t| t.is_a?(String) && t.bytesize <= @config.max_input_bytes }
        raise ArgumentError
      end
      results = @service.bulk_analyze(targets).map { |row| EventExport.new.event(row) }
      reply(200, bulk ? results : results.first)
    rescue ArgumentError, JSON::ParserError, KeyError
      reply(400, error: "Invalid request")
    end

    private

    def permitted?
      @mutex.synchronize do
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @requests.shift while @requests.first && @requests.first <= now - 60
        return false if @requests.size >= @limit

        @requests << now
        true
      end
    end

    def reply(code, data)
      [code, { "content-type" => "application/json", "cache-control" => "no-store" }, [JSON.generate(data)]]
    end
  end
end
