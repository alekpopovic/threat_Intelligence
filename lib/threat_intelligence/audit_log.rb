# frozen_string_literal: true

require "openssl"

module ThreatIntelligence
  # Thread-safe decision summaries. An application supplies and closes the output stream.
  class AuditLog
    attr_reader :head

    def initialize(io, key: nil, head: "")
      raise ArgumentError if key && key.bytesize < 32
      raise ArgumentError unless head.empty? || head.match?(/\A[a-f0-9]{64}\z/)

      @mutex = Mutex.new
      @io = io
      @key = key&.dup&.freeze
      @head = head.dup.freeze
    end

    # Do not print the key or stream.
    def inspect
      "#<ThreatIntelligence::AuditLog>"
    end

    # Append one JSON line with the decision, timestamp and versions.
    def record(result)
      event = { at: Time.now.utc.iso8601, event: "analysis", status: result[:status], verdict: result.verdict,
                review: result.requires_review?, risk: result.risk_level, confidence: result.confidence,
                version: VERSION, scoring: result.dig(:reputation, :scoring_version) }
      @mutex.synchronize do
        if @key
          signature = OpenSSL::HMAC.hexdigest("SHA256", @key, @head + JSON.generate(event)).freeze
          @io.puts(JSON.generate(event.merge(signature: signature)))
          @head = signature
        else
          @io.puts(JSON.generate(event))
        end
      end
    end

    class << self
      # Verify the complete sequence against a separately stored final signature.
      def verify(io, key:, expected_head:, initial: "")
        raise ArgumentError if key.bytesize < 32 || expected_head.empty?

        previous = initial
        io.each_line do |line|
          event = JSON.parse(line)
          return false unless event.is_a?(Hash)

          signature = event.delete("signature")
          computed = OpenSSL::HMAC.hexdigest("SHA256", key, previous + JSON.generate(event))
          return false unless signature.is_a?(String) && OpenSSL.secure_compare(signature, computed)

          previous = computed
        end
        OpenSSL.secure_compare(previous, expected_head)
      rescue JSON::ParserError
        false
      end
    end
  end
end
