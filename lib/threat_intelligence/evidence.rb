# frozen_string_literal: true

module ThreatIntelligence
  # Validate and classify a single provider response.
  class Evidence
    class << self
      # Reject oversized or malformed responses before including them in results.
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

    attr_reader :score, :status, :age

    def initialize(name, data, now: Time.now.to_i, max_age: ThreatIntelligence.config.max_age)
      @score = data[:reputation_score]
      abuse = data[:abuse_confidence_score]
      @score = 100 - abuse if abuse.is_a?(Integer)
      @score = 100.0 - abuse if abuse.is_a?(Float)
      @status = evidence_status(name, data, @score, now, max_age)
      @score = nil unless @status == "scored"
    end

    private

    def evidence_status(name, data, value, now, max_age)
      return data[:status] if %w[disabled skipped].include?(data[:status])
      return "failed" if data[:error] || data[:status] == "failed"
      date = data[:last_analysis_date]
      return "failed" unless date.nil? || (date.is_a?(Integer) && date.between?(0, now))

      return "contextual" if [:otx, :misp].include?(name) || data[:status] == "contextual"
      return "unmatched" if data[:matched] == false
      return "inconclusive" if value.nil?
      return "failed" unless value.is_a?(Numeric) && value.real? && (0..100).cover?(value)

      age = now - date if date
      @age = age
      return "expired" if age && age > max_age

      "scored"
    end
  end
end
