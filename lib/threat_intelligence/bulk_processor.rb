# frozen_string_literal: true

module ThreatIntelligence
  # Run bounded batches while preserving row order and isolating duplicates.
  class BulkProcessor
    def initialize(service, capacity)
      @capacity = capacity
      @service = service
    end

    # Yield independent rows in input order and release workers on exit.
    def run(targets, max_concurrency)
      unless max_concurrency.is_a?(Integer) && (1..64).cover?(max_concurrency)
        raise ArgumentError, "Expected concurrency between 1 and 64"
      end

      pool = Concurrent::FixedThreadPool.new(max_concurrency)
      cache = Hash.new
      targets.each_slice(max_concurrency) do |batch|
        hits = cache.slice(*batch)
        tasks = (batch.uniq - hits.keys).to_h do |value|
          [value, Concurrent::Promise.execute(executor: pool) { @service.analyze(value) }]
        end
        batch.each do |value|
          result = hits[value] || worker_result(tasks.fetch(value))
          if @capacity.positive? && result[:status] == "success"
            cache.delete(value)
            cache.shift if cache.size >= @capacity
            cache[value] = result
          end
          yield copy_result(result)
        end
      end
    ensure
      pool&.shutdown
      pool&.wait_for_termination
    end

    private

    def worker_result(task)
      task.value!
    rescue StandardError
      Result.new(status: "failed", error: "Analysis failed", error_type: "WorkerError")
    end

    def copy_result(value)
      case value
      when Hash
        value.dup.transform_values! { |item| copy_result(item) }
      when Array
        value.map { |item| copy_result(item) }
      when String
        value.dup
      else
        value
      end
    end
  end
end
