# frozen_string_literal: true

module ThreatIntelligence
  class DashboardController < ActionController::Base
    layout false
    protect_from_forgery with: :exception, only: :analyze
    before_action :authorize_dashboard

    def index
      @offline = Engine.settings.offline
      @demo = Engine.demo
    end

    def activity
      settings = Engine.settings
      names = [:virustotal, :abuseipdb] + Clients::Feed::TYPES.keys
      render json: { rows: settings.activity.recent, limit: settings.activity.limit,
                     providers: names.to_h { |name| [name, settings.enabled?(name)] },
                     offline: settings.offline, profile: settings.scoring_profile,
                     scoring: settings.scoring_version, storage: settings.storage, expanded: settings.expanded_warnings }
    end

    def analyze
      value = request.request_parameters["ti_indicator"]
      settings = Engine.settings.dup
      unless value.is_a?(String) && value.present? && value.bytesize <= settings.max_input_bytes
        return render json: { error: "Enter one valid indicator." }, status: 400
      end
      settings.redact_paths = true
      settings.share_query = settings.share_path = false
      settings.analysis_timeout ||= 10
      # A web request must never trigger a persistent feed replacement.
      if settings.storage == :sqlite
        settings.storage = :sqlite_readonly
        settings.local_feeds = []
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
