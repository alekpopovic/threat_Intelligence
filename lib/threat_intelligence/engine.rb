# frozen_string_literal: true

require "threat_intelligence"
require "rails"
require "action_controller/railtie"

module ThreatIntelligence
  # Explicitly mounted dashboard. The host must provide an authorization policy.
  class Engine < ::Rails::Engine
    isolate_namespace ThreatIntelligence

    class << self
      attr_accessor :access, :settings, :demo, :tenant_settings
    end

    self.access = ->(_request) { false }
    self.settings = Config.new.tap do |settings|
      settings.offline = true
      settings.activity = Activity.new
    end
    self.demo = false

    initializer "threat_intelligence.filter_parameters" do |app|
      app.config.filter_parameters += [:ti_indicator, :ti_search, :ti_note, :owner]
    end
  end
end
