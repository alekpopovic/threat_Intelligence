# frozen_string_literal: true

require "threat_intelligence/records"
require "rack"
require "active_job"

module ThreatIntelligence
  module Records
    class Token < ActiveRecord::Base
      self.table_name = "ti_tokens"
      PERMISSIONS = %w[read analyze manage monitor].freeze

      class << self
        def issue(organization:, actor:, permissions:, expires_at:)
          RecordStore.new(organization: organization, actor: actor)
          raise ArgumentError unless expires_at.future? && permissions.any? && (permissions - PERMISSIONS).empty?

          value = SecureRandom.hex(32)
          create!(organization: organization, actor: actor, digest: Digest::SHA256.hexdigest(value),
            permissions: permissions, expires_at: expires_at)
          value
        end

        def revoke(value)
          where(digest: Digest::SHA256.hexdigest(value)).update_all(revoked_at: Time.now.utc)
        end
      end

      def reserve(limit, redis)
        window = Time.now.to_i.div(60)
        if redis
          script = "local n = redis.call('INCR', KEYS[1]); redis.call('EXPIRE', KEYS[1], 120); return n"
          return redis.eval(script, keys: ["ti:api:#{digest}:#{window}"]) <= limit
        end
        self.class.where(id: id).where("minute <> ? OR used < ?", window, limit)
          .update_all(["used = CASE WHEN minute = ? THEN used + 1 ELSE 1 END, minute = ?", window, window]) == 1
      end
    end

    class Job < ActiveRecord::Base
      self.table_name = "ti_jobs"
    end
  end

  class HostJob < ActiveJob::Base
    def perform(organization, uid)
      job = Records::Job.find_by!(organization: organization, uid: uid)
      return unless Records::Job.where(id: job.id, status: "queued").update_all(status: "running") == 1

      begin
        config = APIv2.settings_for(RecordStore.new(organization: organization, actor: job.actor))
        result = ThreatIntelligence.analyze(job.host, config: config)
        job.update!(status: "completed", analysis_id: result[:analysis_id], host: nil)
      rescue StandardError
        job.update!(status: "failed", host: nil)
        raise
      end
    end
  end

  # Mount at /api/v2, independently of browser session authentication.
  class APIv2
    ROUTES = {
      "read" => %w[indicators indicators/{id} indicators/{id}/history alerts reports statistics quality providers feeds jobs/{id} openapi.json],
      "monitor" => %w[health readiness version metrics],
      "analyze" => %w[analyze bulk jobs],
      "manage" => %w[alerts/{id} indicators/{id}/lifecycle],
    }.freeze

    class << self
      attr_accessor :tenant_settings

      def settings_for(store)
        settings = tenant_settings ? tenant_settings.call(store.organization).dup : Config.new.tap { |c| c.offline = true }
        settings.activity = store
        settings.redis_namespace = Digest::SHA256.hexdigest(JSON.generate([settings.redis_namespace, store.organization]))
        settings.redact_paths = true
        settings.share_query = settings.share_path = false
        settings.analysis_timeout ||= 10
        if settings.storage == :sqlite
          settings.storage = :sqlite_readonly
          settings.local_feeds = []
        end
        settings
      end

      def specification
        paths = {}
        ROUTES.each do |permission, routes|
          routes.each do |route|
            method = { "manage" => "patch", "analyze" => "post" }.fetch(permission, "get")
            operation = { summary: "#{permission.capitalize} · #{route}", security: [{ bearer: [] }],
              responses: { "2XX" => { description: "JSON response" }, "default" => { description: "Request error" } } }
            if route.include?("{id}")
              operation[:parameters] = [{ in: "path", name: "id", required: true, schema: { type: "string" } }]
            end
            if method != "get"
              properties = case route
              when "indicators/{id}/lifecycle" then { state: { type: "string" } }
              when "bulk" then { targets: { type: "array", items: { type: "string" }, maxItems: 100 } }
              when "alerts/{id}" then { lock_version: { type: "integer" }, status: { type: "string", enum: Records::Case::STATUSES } }
              else { target: { type: "string" } }
              end
              schema = { type: "object", properties: properties, required: [properties.keys.first.to_s] }
              operation[:requestBody] = { required: true, content: { "application/json" => { schema: schema } } }
            end
            paths["/#{route}"] = { method => operation }
          end
        end
        { openapi: "3.1.0", info: { title: "Threat Intelligence API", version: VERSION }, paths: paths,
          components: { securitySchemes: { bearer: { type: "http", scheme: "bearer" } } } }
      end
    end

    def initialize(per_minute: 60, redis: nil)
      raise ArgumentError unless per_minute.is_a?(Integer) && per_minute.positive?

      @limit = per_minute
      @redis = redis
    end

    def call(env)
      dup.handle(Rack::Request.new(env))
    end

    def handle(request)
      @request_id = SecureRandom.uuid
      value = request.get_header("HTTP_AUTHORIZATION").to_s[/\ABearer ([0-9a-f]{64})\z/, 1]
      token = value && Records::Token.find_by(digest: Digest::SHA256.hexdigest(value), revoked_at: nil)
      return reply(401, error: "Unauthorized") unless token && token.expires_at.future?
      return reply(429, error: "Quota exceeded") unless token.reserve(@limit, @redis)

      @store = RecordStore.new(organization: token.organization, actor: token.actor)
      path = request.path_info.delete_prefix("/")
      route = path.sub(%r{\A(indicators|jobs|alerts)/[a-f0-9-]+(?=/|\z)}) { "#{$1}/{id}" }
      scope = ROUTES.find { |_, items| items.include?(route) }&.first
      method = { "manage" => "PATCH", "analyze" => "POST" }.fetch(scope, "GET")
      return reply(404, error: "Unknown route") unless scope && request.request_method == method

      @store.audit("api.#{route}", @request_id)
      return reply(403, error: "Forbidden") unless token.permissions.include?(scope)

      @config = self.class.settings_for(@store)
      id = path.split("/")[1]
      return reply(200, read(route, id, request.GET)) if method == "GET"
      return reply(415, error: "Expected JSON") unless request.media_type == "application/json"

      raw = request.body&.read(65_537).to_s
      return reply(413, error: "Request too large") if raw.bytesize > 65_536

      input = JSON.parse(raw, max_nesting: 5)
      raise ArgumentError unless input.is_a?(Hash)

      write(route, id, input)
    rescue ArgumentError, TypeError, JSON::ParserError, KeyError, ActiveRecord::RecordInvalid
      reply(400, error: "Invalid request")
    rescue ActiveRecord::RecordNotFound
      reply(404, error: "Unknown record")
    rescue ActiveRecord::StaleObjectError
      reply(409, error: "Stale request")
    rescue Redis::BaseError, ActiveRecord::ConnectionNotEstablished
      reply(503, error: "Storage unavailable")
    end

    private

    def read(route, id, params)
      page = Integer(params.fetch("page", 0))
      raise ArgumentError unless page.between?(0, 1_000_000)

      case route
      when "openapi.json" then self.class.specification
      when "health" then { status: "ok" }
      when "readiness" then { ready: Records::Analysis.table_exists? }
      when "version" then { version: VERSION }
      when "providers" then ([:virustotal, :abuseipdb] + Clients::Feed::TYPES.keys).to_h { |n| [n, @config.enabled?(n)] }
      when "feeds"
        @store.scope(Records::Feed).order(:name).limit(100).select(:name, :status, :version, :active, :expired, :stale).as_json
      when "statistics", "metrics" then { verdicts: @store.scope(Records::Analysis).group(:verdict).count }
      when "quality" then { reviews: @store.quality }
      when "reports" then @store.page("days" => 0, "page" => page, "summary" => false)
      when "alerts" then @store.cases("alert", page: page)
      when "indicators" then @store.scope(Records::Indicator).order(:id).offset(page * 25).limit(25).select(:id, :kind, :value, :state).as_json
      when "indicators/{id}" then @store.scope(Records::Indicator).find(Integer(id)).attributes.slice("id", "kind", "value", "state")
      when "indicators/{id}/history"
        item = @store.scope(Records::Indicator).find(Integer(id))
        @store.scope(Records::Analysis).where(indicator: item).order(id: :desc).offset(page * 25).limit(25).pluck(:payload)
      when "jobs/{id}" then @store.scope(Records::Job).find_by!(uid: id).attributes.slice("uid", "status", "analysis_id")
      end
    end

    def write(route, id, input)
      if route == "indicators/{id}/lifecycle"
        @store.lifecycle(Integer(id), input.fetch("state"))
        return reply(200, saved: true)
      end
      if route == "alerts/{id}"
        alert = @store.scope(Records::Case).where(kind: "alert").find(Integer(id))
        return reply(200, version: @store.update_case(alert.id, input).lock_version)
      end
      targets = route == "bulk" ? input["targets"] : [input["target"]]
      unless targets.is_a?(Array) && targets.size.between?(1, 100) && targets.all? { |v| v.is_a?(String) && v.bytesize.between?(1, @config.max_input_bytes) }
        raise ArgumentError
      end
      if route == "jobs"
        host = targets.first
        raise ArgumentError unless Target.ip(host) || Target.domain?(host)

        job = @store.scope(Records::Job).create!(actor: @store.actor, uid: SecureRandom.uuid, host: host, status: "queued")
        HostJob.perform_later(@store.organization, job.uid)
        return reply(202, uid: job.uid)
      end
      results = ThreatIntelligence.with_service(config: @config) do |service|
        targets.map { |target| @store.summary(service.analyze(target)) }
      end
      reply(200, route == "bulk" ? results : results.first)
    end

    def reply(status, body)
      [status, { "content-type" => "application/json", "cache-control" => "no-store", "x-request-id" => @request_id }, [JSON.generate(body)]]
    end
  end
end
