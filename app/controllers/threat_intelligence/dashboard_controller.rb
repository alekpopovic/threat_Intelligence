# frozen_string_literal: true

module ThreatIntelligence
  class DashboardController < ActionController::Base
    layout false
    protect_from_forgery with: :exception, only: [:analyze, :query, :cases, :change]
    before_action :authorize_dashboard

    def index
      @offline = @settings.offline
      @persistent = @settings.activity.respond_to?(:page)
      @demo = Engine.demo
    end

    def activity
      settings = @settings
      names = [:virustotal, :abuseipdb] + Clients::Feed::TYPES.keys
      rows = settings.activity.respond_to?(:page) ? [] : settings.activity.recent
      render json: { role: @role, rows: rows, limit: settings.activity.limit,
                     providers: names.to_h { |name| [name, settings.enabled?(name)] },
                     offline: settings.offline, profile: settings.scoring_profile,
                     scoring: settings.scoring_version, storage: settings.storage, expanded: settings.expanded_warnings }
    end

    def cases
      store = @settings.activity
      return head :not_found unless store.respond_to?(:cases)

      input = request.request_parameters
      if input["id"]
        render json: store.case_detail(Integer(input["id"]))
      else
        render json: store.cases(input["kind"], page: Integer(input.fetch("page", 0)), status: input["status"])
      end
    rescue ArgumentError, TypeError
      head :bad_request
    rescue ActiveRecord::RecordNotFound
      head :not_found
    end

    def change
      store = @settings.activity
      return head :not_found unless store.respond_to?(:update_case)

      input = request.request_parameters
      if @role == "analyst"
        return head :forbidden if input["promote"].present? || input["status"] == "suppressed"

        input = input.slice("id", "status", "ti_note", "lock_version", "label")
      end
      store.update_case(Integer(input.fetch("id")), input)
      render json: { saved: true }
    rescue ActiveRecord::StaleObjectError
      head :conflict
    rescue ActiveRecord::RecordNotFound
      head :not_found
    rescue ArgumentError, TypeError, KeyError, ActiveRecord::RecordInvalid
      head :unprocessable_entity
    end

    def query
      store = @settings.activity
      return head :not_found unless store.respond_to?(:page)

      input = request.request_parameters
      return head :forbidden if input["limit"].to_s == "1000" && @role == "viewer"

      render json: input["uid"] ? store.detail(input["uid"].to_s) : store.page(input)
    rescue ArgumentError, TypeError
      head :bad_request
    rescue ActiveRecord::RecordNotFound
      head :not_found
    end

    def analyze
      value = request.request_parameters["ti_indicator"]
      settings = @settings.dup
      batch = value.is_a?(Array)
      inputs = batch ? value : [value]
      unless inputs.size.between?(1, 25) && inputs.all? { |v| v.is_a?(String) && v.present? && v.bytesize <= settings.max_input_bytes }
        return render json: { error: "Enter up to 25 indicators." }, status: 400
      end
      settings.redact_paths = true
      settings.share_query = settings.share_path = false
      settings.analysis_timeout ||= 10
      # A web request must never trigger a persistent feed replacement.
      if settings.storage == :sqlite
        settings.storage = :sqlite_readonly
        settings.local_feeds = []
      end
      if batch
        rows = ThreatIntelligence.with_service(config: settings) do |service|
          inputs.map { |target| settings.activity.summary(service.analyze(target)) }
        end
        return render json: { results: rows }
      end
      result = ThreatIntelligence.analyze(value, config: settings)
      return render json: { error: "Invalid indicator. Check the format." }, status: 422 if result[:error]

      render json: settings.activity.summary(result)
    end

    def style
      render body: File.read(Engine.root.join("dashboard", "style.css")), content_type: "text/css"
    end

    def script
      render body: File.read(Engine.root.join("dashboard", "script.js")), content_type: "application/javascript"
    end

    private

    def authorize_dashboard
      response.headers["Cache-Control"] = "private, no-store"
      response.headers["Referrer-Policy"] = "no-referrer"
      identity = Engine.access.call(request)
      if identity == true
        @role = "admin"
        @settings = Engine.settings
      elsif identity.is_a?(Hash) && defined?(RecordStore)
        @role = identity.fetch(:role).to_s
        return head :forbidden unless %w[viewer analyst manager admin].include?(@role)

        store = RecordStore.new(organization: identity.fetch(:organization), actor: identity.fetch(:actor))
        @settings = if Engine.tenant_settings
          Engine.tenant_settings.call(store.organization).dup
        else
          Config.new.tap { |config| config.offline = true }
        end
        return head :forbidden unless @settings.is_a?(Config)

        @settings.redis_namespace = Digest::SHA256.hexdigest(JSON.generate([@settings.redis_namespace, store.organization]))
        @settings.activity = store
      else
        return head :forbidden
      end
      head :forbidden if @role == "viewer" && %w[analyze change].include?(action_name)
    rescue ArgumentError, KeyError
      head :forbidden
    end
  end
end
