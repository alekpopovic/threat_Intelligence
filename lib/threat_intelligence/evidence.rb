# frozen_string_literal: true

module ThreatIntelligence
  class Evidence
    class << self
      def sanitize(data, limit)
        if data.is_a?(Hash) && valid?(data, 0, limit) && JSON.generate(data).bytesize <= limit
          return data
        end

        invalid
      rescue StandardError
        invalid
      end

      private

      def invalid
        { error: "Invalid provider evidence", error_type: "InvalidResponseError" }
      end

      def valid?(value, depth, limit)
        return false if depth > 24

        case value
        when String
          value.bytesize <= limit && value.valid_encoding? && (value.encoding == Encoding::UTF_8 || value.ascii_only?)
        when Float then value.finite?
        when Integer, TrueClass, FalseClass, NilClass then true
        when Hash
          keys = value.keys
          keys.all? { |k| k.is_a?(Symbol) || k.is_a?(String) } &&
            keys.map(&:to_s).uniq.size == keys.size && value.values.all? { |v| valid?(v, depth + 1, limit) }
        when Array then value.all? { |v| valid?(v, depth + 1, limit) }
        else false
        end
      end
    end
  end
end
