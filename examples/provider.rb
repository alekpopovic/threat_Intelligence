# frozen_string_literal: true

require "threat_intelligence"

class Inventory < ThreatIntelligence::Provider
  provider_name :inventory
  supports :hash

  def lookup(_type, value)
    contextual(in_inventory: value == "a" * 64)
  end
end

registry = Inventory.new.register(ThreatIntelligence::Registry.new)
config = ThreatIntelligence::Config.new
config.virustotal_api_key = nil
config.redis_url = nil
puts ThreatIntelligence.analyze("a" * 64, config: config, registry: registry).providers.to_json
