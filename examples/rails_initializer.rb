# frozen_string_literal: true

# Copy to config/initializers/threat_intelligence.rb in a Rails application.
require "threat_intelligence/rails"

ThreatIntelligence.configure do |config|
  config.cache_store = Rails.cache
  config.observer = ThreatIntelligence::Metrics.new(notifications: ActiveSupport::Notifications)
end
