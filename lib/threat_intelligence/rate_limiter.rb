# frozen_string_literal: true

module ThreatIntelligence
  class RateLimiter
    def initialize(limit, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }, sleeper: Kernel)
      raise ArgumentError, "Expected a positive request limit" unless limit.is_a?(Integer) && limit.positive?

      @limit = limit
      @clock = clock
      @sleeper = sleeper
      @requests = []
      @mutex = Mutex.new
    end

    def wait_if_needed
      loop do
        delay = @mutex.synchronize do
          now = @clock.call
          @requests.shift while @requests.first && @requests.first <= now - 60
          if @requests.size < @limit
            @requests << now
            return
          end
          @requests.first + 60 - now
        end
        @sleeper.sleep(delay)
      end
    end
  end
end
