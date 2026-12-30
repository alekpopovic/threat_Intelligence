# frozen_string_literal: true

require "threat_intelligence"
require "sidekiq"

module ThreatIntelligence
  # Sidekiq worker for background analysis.
  class AnalysisWorker
    include Sidekiq::Job

    class << self
      # Enqueue only the normalized host.
      def enqueue_host(target)
        perform_async(Target.job_host(target))
      end
    end

    # Analyze a target and notify the configured observer.
    def perform(target)
      result = ThreatIntelligence.analyze(target)
      ThreatIntelligence.config.observer&.call(event: result[:status].to_sym, provider: :worker)
      result
    end
  end
end
