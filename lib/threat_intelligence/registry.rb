# frozen_string_literal: true

module ThreatIntelligence
  # Register thread-safe clients by name and supported indicator types.
  class Registry
    def initialize
      @entries = {}
    end

    def register(name, types:, client:)
      raise ArgumentError, "Invalid provider" unless name.is_a?(Symbol) && client.respond_to?(:lookup)
      raise ArgumentError, "Duplicate provider" if @entries.key?(name) || [:virustotal, :abuseipdb, :local_feed].include?(name)

      @entries[name] = [types, client]
      self
    end

    # List provider names supporting an indicator type.
    def names_for(type)
      @entries.keys.select { |name| @entries.fetch(name).first.include?(type) }
    end

    # Call one registered provider and normalize exceptions to error records.
    def lookup(name, type, value)
      types, client = @entries.fetch(name)
      raise ArgumentError unless types.include?(type)

      evidence = client.lookup(type, value)
      evidence.is_a?(Hash) ? evidence : { error: "Invalid evidence", error_type: "InvalidResponseError" }
    rescue Timeout::Error
      { error: "Provider timed out", error_type: "ProviderTimeout" }
    rescue StandardError
      { error: "Provider unavailable", error_type: "ProviderUnavailable" }
    end

    # Collect responses from eligible clients within one deadline.
    def query(type, value, deadline: Deadline.new)
      names_for(type).to_h { |name| [name, deadline.call { lookup(name, type, value) }] }
    end

    # Close registered clients that support cleanup.
    def close
      @entries.each_value do |_, client|
        next unless client.respond_to?(:close)

        # @type var client: _Provider & _Closable
        client.close
      end
    end
  end
end
