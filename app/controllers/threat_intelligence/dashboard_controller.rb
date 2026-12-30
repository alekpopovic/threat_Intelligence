# frozen_string_literal: true

module ThreatIntelligence
  class DashboardController < ActionController::Base
    layout false
    protect_from_forgery with: :exception, only: [:analyze, :query, :cases, :change]
    before_action :authorize_dashboard

    def index
      @offline = Engine.settings.offline
      @persistent = Engine.settings.activity.respond_to?(:page)
      @demo = Engine.demo
    end

    def activity
      settings = Engine.settings
      names = [:virustotal, :abuseipdb] + Clients::Feed::TYPES.keys
      rows = settings.activity.respond_to?(:page) ? [] : settings.activity.recent
      render json: { rows: rows, limit: settings.activity.limit,
                     providers: names.to_h { |name| [name, settings.enabled?(name)] },
                     offline: settings.offline, profile: settings.scoring_profile,
                     scoring: settings.scoring_version, storage: settings.storage, expanded: settings.expanded_warnings }
    end

    def cases
      store = Engine.settings.activity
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
      store = Engine.settings.activity
      return head :not_found unless store.respond_to?(:update_case)

      input = request.request_parameters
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
      store = Engine.settings.activity
      return head :not_found unless store.respond_to?(:page)

      input = request.request_parameters
      render json: input["uid"] ? store.detail(input["uid"].to_s) : store.page(input)
    rescue ArgumentError, TypeError
      head :bad_request
    rescue ActiveRecord::RecordNotFound
      head :not_found
    end

    def analyze
      value = request.request_parameters["ti_indicator"]
      settings = Engine.settings.dup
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
      head :forbidden unless Engine.access.call(request)
    end
  end
end
