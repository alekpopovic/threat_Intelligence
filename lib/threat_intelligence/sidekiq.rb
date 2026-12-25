# frozen_string_literal: true

require "threat_intelligence"
require "sidekiq"

module ThreatIntelligence
  class AnalysisWorker
    include Sidekiq::Job

    def perform(target)
      result = ThreatIntelligence.analyze(target)
      ThreatIntelligence.config.observer&.call(event: result[:status].to_sym, provider: :worker)
      result
    end
  end
end
