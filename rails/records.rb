# frozen_string_literal: true

require "active_record"

module ThreatIntelligence
  module Records
    class Indicator < ActiveRecord::Base
      self.table_name = "ti_indicators"
    end

    class Analysis < ActiveRecord::Base
      self.table_name = "ti_analyses"
      belongs_to :indicator
    end

    class Evidence < ActiveRecord::Base
      self.table_name = "ti_evidence"
    end

    class Detection < ActiveRecord::Base
      self.table_name = "ti_detections"
    end

    class AuditEvent < ActiveRecord::Base
      self.table_name = "ti_audit_events"
    end

    class Job < ActiveRecord::Base
      self.table_name = "ti_jobs"
    end

    class Feed < ActiveRecord::Base
      self.table_name = "ti_feeds"
    end
  end

  # Bind one store to one trusted host identity. Never read organization from request parameters.
  class RecordStore < Activity
    attr_reader :organization, :actor

    def initialize(organization:, actor: "service", limit: 2000)
      super(limit: limit)
      [organization, actor].each do |value|
        raise ArgumentError unless value.is_a?(String) && value.match?(/\A[a-zA-Z0-9_.@-]{1,96}\z/)
      end
      @organization = organization.dup.freeze
      @actor = actor.dup.freeze
    end

    # A request always gets a fresh settings object and its own organization scope.
    def settings(resolver)
      config = resolver ? resolver.call(organization).dup : Config.new.tap { |c| c.offline = true }
      raise ArgumentError unless config.is_a?(Config)

      config.activity = self
      config.redis_namespace = Digest::SHA256.hexdigest(JSON.generate([config.redis_namespace, organization]))
      config.web
    end

    def scope(model)
      model.where(organization: organization)
    end

    def audit(action, subject)
      scope(Records::AuditEvent).create!(actor: actor, action: action, subject: subject.to_s)
    end

    def cleanup(days:, apply: false)
      raise ArgumentError unless days.is_a?(Integer) && days.positive?

      candidates = scope(Records::Analysis).where(observed_at: ...(Time.now.utc - days * 86_400))
        .where.not(uid: scope(Records::Case).select(:uid))
      return candidates.count unless apply

      removed = candidates.in_batches.sum(&:delete_all)
      audit("retention.deleted", removed)
      removed
    end

    def lifecycle(id, state)
      raise ArgumentError unless %w[new active stale expired disputed revoked].include?(state)

      item = scope(Records::Indicator).find(id)
      item.with_lock do
        item.update!(state: state)
        audit("indicator.#{state}", id)
      end
    end

    def recent
      scope(Records::Analysis).order(observed_at: :desc, id: :desc).limit(limit).pluck(:payload).map(&:deep_symbolize_keys)
    end

    def record(result, at: Time.now)
      row = summary(result, at: at)
      return unless row[:target]

      ActiveRecord::Base.connection_pool.with_connection do
        Records::Analysis.transaction do
          item = identify(row)
          observation = scope(Records::Analysis).create!(indicator: item, uid: row.fetch(:analysis_id), payload: row,
            verdict: row[:verdict], review: row[:requires_review], risk: row[:risk_score], day: at.getutc.to_date, observed_at: at)
          row[:sources].each do |name, state|
            evidence = result.explanation.find { |entry| entry[:provider] == name } || {}
            scope(Records::Evidence).create!(analysis_id: observation.id, name: name, status: state,
              details: evidence.slice(:weight, :reputation, :share, :contribution, :quality_factor))
          end
          Array(result[:rule_matches]).each do |rule|
            scope(Records::Detection).create!(analysis_id: observation.id, name: rule[:name], status: rule[:action], details: {})
          end
          if result.suspicious?
            open_case("alert", item.id, observation.uid, result.malicious? ? "high" : "medium")
          end
          audit("analysis.created", observation.uid)
        end
      end
      nil
    end

    private

    def identify(row)
      value = row.fetch(:target).to_s
      kind = row.fetch(:indicator_type).to_s
      fingerprint = Digest::SHA256.hexdigest(JSON.generate([kind, value]))
      scope(Records::Indicator).find_or_create_by!(fingerprint: fingerprint) do |item|
        item.value = value
        item.kind = kind
        item.host = kind == "url" ? Target.url(value).hostname : value
      end
    end
  end
end

require_relative "queries"
require_relative "operations"
