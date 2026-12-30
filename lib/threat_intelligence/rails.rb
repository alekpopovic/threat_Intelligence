# frozen_string_literal: true

require "threat_intelligence"
require "active_model"
require "active_job"
require "active_support/notifications"

module ThreatIntelligence
  # Active Model validation based on analysis results.
  class ReputationValidator < ActiveModel::EachValidator
    # Add an error for malicious or failed checks and optionally unknown verdicts.
    def validate_each(record, attribute, value)
      result = ThreatIntelligence.analyze(value)
      if result.malicious? || result[:error] || (options[:reject_unknown] && [:unknown, :inconclusive].include?(result.verdict))
        record.errors.add(attribute, options.fetch(:message, :invalid))
      end
    end
  end

  # Active Job adapter for asynchronous host analysis.
  class AnalysisJob < ActiveJob::Base
    self.log_arguments = false

    class << self
      # Queue only the normalized host from an input.
      def enqueue_host(target)
        perform_later(Target.job_host(target))
      end
    end

    # Analyze a target and emit an Active Support notification.
    def perform(target)
      result = ThreatIntelligence.analyze(target)
      ActiveSupport::Notifications.instrument("threat_intelligence.analysis", result: result)
      result
    end
  end
end
