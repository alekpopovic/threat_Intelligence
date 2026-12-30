# frozen_string_literal: true

module ThreatIntelligence
  # Thread-safe decision summaries. An application supplies and closes the output stream.
  class AuditLog
    def initialize(io)
      @mutex = Mutex.new
      @io = io
    end

    # Append one JSON line with the decision, timestamp and versions.
    def record(result)
      event = { at: Time.now.utc.iso8601, event: "analysis", status: result[:status], verdict: result.verdict,
                review: result.requires_review?, risk: result.risk_level, confidence: result.confidence,
                version: VERSION, scoring: result.dig(:reputation, :scoring_version) }
      @mutex.synchronize { @io.puts(JSON.generate(event)) }
    end
  end
end
