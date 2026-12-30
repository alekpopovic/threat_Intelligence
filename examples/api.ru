# frozen_string_literal: true

require "threat_intelligence"

app = ThreatIntelligence::API.new(token: ENV.fetch("TI_API_TOKEN"))
at_exit { app.close }
run app
