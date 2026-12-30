# frozen_string_literal: true

require "timeout"

module ThreatIntelligence
  # One monotonic budget per input, shared by all providers and nested domain lookups.
  class Deadline
    def initialize(seconds = nil, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @clock = clock
      @expires = @clock.call + seconds if seconds
    end

    def expired?
      !!@expires && @clock.call >= @expires
    end

    # Run a lookup in the remaining budget and convert timeouts to error records.
    def call(&block)
      return invoke(&block) unless @expires

      remaining = @expires - @clock.call
      return failure if remaining <= 0

      Timeout.timeout(remaining) { invoke(&block) }
    rescue Timeout::Error
      failure
    end

    private

    # Provider timeouts can occur independently of the outer analysis timer.
    def invoke
      yield
    rescue Timeout::Error
      { error: "Provider timed out", error_type: "ProviderTimeout" }
    end

    def failure
      { error: "Analysis deadline exceeded", error_type: "DeadlineExceeded" }
    end
  end
end
