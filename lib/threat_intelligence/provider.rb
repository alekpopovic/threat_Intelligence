# frozen_string_literal: true

module ThreatIntelligence
  # Base class for custom evidence clients. Declare a symbolic name and supported types.
  class Provider
    # Indicator types available to provider implementations.
    TYPES = [:ip, :domain, :url, :hash, :asn].freeze

    class << self
      def provider_name(name = nil)
        return @name if name.nil?

        raise ArgumentError, "Expected provider symbol" unless name.is_a?(Symbol) && name.to_s.match?(/\A[a-z][a-z0-9_]*\z/)

        @name = name
      end

      def supports(*types)
        return @types if types.empty?

        raise ArgumentError, "Invalid provider type" unless (types - TYPES).empty?

        @types = types.uniq.freeze
      end
    end

    def register(registry)
      types = self.class.supports
      raise ArgumentError, "Missing supported types" unless types

      name = self.class.provider_name
      raise ArgumentError, "Missing provider name" unless name

      registry.register(name, types: types, client: self)
    end

    # Implement this method in the adapter and return JSON-compatible evidence.
    def lookup(_type, _value)
      raise ArgumentError, "Implement lookup(type, value)"
    end

    private

    def scored(score, **fields)
      unless score.is_a?(Numeric) && score.real? && score.finite? && score.between?(0, 100)
        raise ArgumentError, "Invalid reputation"
      end

      fields.merge(reputation_score: score)
    end

    def contextual(**fields)
      fields.merge(status: "contextual")
    end
  end
end
