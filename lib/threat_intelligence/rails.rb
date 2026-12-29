# frozen_string_literal: true

require "threat_intelligence"
require "active_model"
require "active_job"
require "active_support/notifications"

module ThreatIntelligence
  class ReputationValidator < ActiveModel::EachValidator
    def validate_each(record, attribute, value)
      result = ThreatIntelligence.analyze(value)
      if result.malicious? || result[:error] || (options[:reject_unknown] && [:unknown, :inconclusive].include?(result.verdict))
        record.errors.add(attribute, options.fetch(:message, :invalid))
      end
    end
  end

  class AnalysisJob < ActiveJob::Base
    self.log_arguments = false

    class << self
      def enqueue_host(target)
        perform_later(Target.job_host(target))
      end
    end

    def perform(target)
      result = ThreatIntelligence.analyze(target)
      ActiveSupport::Notifications.instrument("threat_intelligence.analysis", result: result)
      result
    end
  end
end
