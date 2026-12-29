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

    def names_for(type)
      @entries.keys.select { |name| @entries.fetch(name).first.include?(type) }
    end

    def query(type, value, deadline: Deadline.new)
      # @type var results: Hash[Symbol, data]
      results = {}
      @entries.each do |name, (types, client)|
        next unless types.include?(type)

        begin
          evidence = deadline.call { client.lookup(type, value) }
          results[name] = evidence.is_a?(Hash) ? evidence : { error: "Invalid evidence", error_type: "InvalidResponseError" }
        rescue StandardError
          results[name] = { error: "Provider unavailable", error_type: "ProviderUnavailable" }
        end
      end
      results
    end

    def close
      @entries.each_value do |_, client|
        next unless client.respond_to?(:close)

        # @type var client: _Provider & _Closable
        client.close
      end
    end
  end
end
