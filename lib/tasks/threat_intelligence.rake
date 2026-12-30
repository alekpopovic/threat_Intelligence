# frozen_string_literal: true

namespace :threat_intelligence do
  task workspace: :environment do
    require "threat_intelligence/automation"
    @workspace = ThreatIntelligence::RecordStore.new(organization: ENV.fetch("TI_ORGANIZATION"))
  end

  desc "Check installed migrations and configuration"
  task doctor: :workspace do
    ThreatIntelligence::Engine.settings.validate!
    tables = ActiveRecord::Base.connection.tables
    missing = %w[ti_indicators ti_analyses ti_evidence ti_detections ti_audit_events ti_cases ti_notes ti_tokens ti_jobs ti_reviews ti_feeds] - tables
    abort "Missing tables #{missing.join(", ")}" unless missing.empty?
    puts JSON.generate(version: ThreatIntelligence::VERSION, status: "ok")
  end

  desc "Report aggregate verdicts"
  task stats: :workspace do
    puts JSON.generate(@workspace.scope(ThreatIntelligence::Records::Analysis).group(:verdict).count)
  end

  desc "Escalate overdue records"
  task escalate: :workspace do
    @workspace.escalate!
  end

  desc "Preview analysis retention, or set TI_APPLY=yes to remove old unlinked observations"
  task cleanup: :workspace do
    puts JSON.generate(rows: @workspace.cleanup(days: Integer(ENV.fetch("TI_RETENTION_DAYS")), apply: ENV["TI_APPLY"] == "yes"))
  end

  namespace :feeds do
    desc "Synchronize a configured signed feed"
    task sync: :workspace do
      puts ThreatIntelligence::FeedSync.new(@workspace.organization, ENV.fetch("TI_FEED")).sync
    end
  end
end
