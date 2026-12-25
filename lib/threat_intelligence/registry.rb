# frozen_string_literal: true

module ThreatIntelligence
  class Registry
    def initialize
      @entries = {}
    end

    def register(name, types:, client:)
      raise ArgumentError, "Invalid provider" unless name.is_a?(Symbol) && client.respond_to?(:lookup)
      raise ArgumentError, "Duplicate provider" if @entries.key?(name) || [:virustotal, :abuseipdb].include?(name)

      @entries[name] = [types, client]
      self
    end

    def query(type, value)
      results = {}
      @entries.each do |name, (types, client)|
        next unless types.include?(type)

        begin
          evidence = client.lookup(type, value)
          results[name] = evidence.is_a?(Hash) ? evidence : { error: "Invalid evidence" }
        rescue StandardError
          results[name] = { error: "Provider unavailable" }
        end
      end
      results
    end

    def close
      @entries.each_value { |_, client| client.close if client.respond_to?(:close) }
    end
  end
end
