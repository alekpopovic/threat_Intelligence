# frozen_string_literal: true

require "timeout"

module ThreatIntelligence
  # One monotonic budget per input, shared by all providers and nested domain lookups.
  class Deadline
    def initialize(seconds = nil, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @clock = clock
      @expires = @clock.call + seconds if seconds
    end

    def call(&block)
      return yield unless @expires

      remaining = @expires - @clock.call
      return failure if remaining <= 0

      Timeout.timeout(remaining, &block)
    rescue Timeout::Error
      failure
    end

    private

    def failure
      { error: "Analysis deadline exceeded", error_type: "DeadlineExceeded" }
    end
  end
end
