# frozen_string_literal: true

require "threat_intelligence"

abort "Enable only for an authorized provider test indicator" unless ENV["TI_LIVE"] == "1"
ThreatIntelligence::CLI.run(["providers", "health", "--live"])
