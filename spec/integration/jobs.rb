# frozen_string_literal: true

# Run outside Bundler with optional integrations installed.
require "threat_intelligence/rails"
require "threat_intelligence/sidekiq"

ActiveJob::Base.queue_adapter = :test
Sidekiq.testing!(:fake)
["https://example.org/SECRET?q=SECRET#SECRET", "SECRET@example.org"].each do |target|
  ThreatIntelligence::AnalysisJob.enqueue_host(target)
  ThreatIntelligence::AnalysisWorker.enqueue_host(target)
end
[ActiveJob::Base.queue_adapter.enqueued_jobs, ThreatIntelligence::AnalysisWorker.jobs].each do |jobs|
  raise "Invalid job count" unless jobs.size == 2
  raise "Sensitive job data" if jobs.inspect.include?("SECRET")
  raise "Wrong job target" unless jobs.all? { |job| job["arguments"] == ["example.org"] || job["args"] == ["example.org"] }
end
