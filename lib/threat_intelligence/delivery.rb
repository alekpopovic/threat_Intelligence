# frozen_string_literal: true

module ThreatIntelligence
  # Explicit outbound batch delivery. Never invoked by analysis or report generation.
  class Delivery < Clients::BaseAPI
    def initialize(endpoint:, format:, token:, config: ThreatIntelligence.config, failures: nil)
      @endpoint = URI.parse(endpoint)
      raise ArgumentError unless @endpoint.is_a?(URI::HTTPS) && @endpoint.hostname && !@endpoint.userinfo && !@endpoint.fragment
      raise ArgumentError if @endpoint.query && !(format == :sentinel && @endpoint.query.to_s.match?(/\Aapi-version=[\w.-]+\z/))
      raise ArgumentError unless [:elastic, :opensearch, :splunk, :sentinel, :webhook].include?(format) && token.match?(/\A[!-~]+\z/)

      @format = format
      @failure_log = failures
      @bulk = [:elastic, :opensearch].include?(format)
      scheme = format == :splunk ? "Splunk" : "Bearer"
      @headers = { "Authorization" => "#{scheme} #{token}", "Content-Type" => @bulk ? "application/x-ndjson" : "application/json" }
      super(config: config.snapshot, provider: :delivery)
    rescue URI::InvalidURIError
      raise ArgumentError, "Invalid delivery endpoint", cause: nil
    end

    # Return the accepted count or raise on the first unsuccessful batch.
    def deliver(rows, batch_size: 100, max_bytes: 1_000_000)
      raise ArgumentError if @config.offline || !batch_size.between?(1, 1000) || max_bytes <= 0

      sent = 0
      rows.each_slice(batch_size) do |batch|
        body, key = payload(batch)
        raise ArgumentError, "Batch too large" if body.bytesize > max_bytes

        transmit(body, key)
        sent += batch.size
      rescue StandardError => e
        @failure_log&.puts(JSON.generate(offset: sent, count: batch.size, error: e.class.name))
        raise Clients::HTTPError, "Delivery failed at offset #{sent}", cause: nil
      end
      sent
    end

    private

    def payload(batch)
      records = batch.map do |row|
        fields = EventExport.new.event(row)
        if row[:url]
          uri = Target.url(row[:url]) || raise(ArgumentError)
          fields[:target] = Target.redact(uri, hide_path: true)
        end
        fields
      end
      ids = records.map do |fields|
        Digest::SHA256.hexdigest(JSON.generate(fields[:analysis_id] || fields.reject { |k, _| k == :exported_at }))
      end
      key = Digest::SHA256.hexdigest(ids.join)
      return [JSON.generate(records), key] unless @bulk || @format == :splunk

      body = records.zip(ids).map do |fields, id|
        if @bulk
          JSON.generate(index: { _id: id }) + "\n" + JSON.generate(fields) + "\n"
        else
          JSON.generate(sourcetype: "threat_intelligence", event: fields) + "\n"
        end
      end.join
      [body, key]
    end

    def transmit(body, key)
      headers = @headers.merge("Idempotency-Key" => key)
      attempts = 0
      loop do
        code, delay, response = exchange(@endpoint, headers, body)
        if code == 429 || (@bulk && [502, 503, 504].include?(code))
          wait = retry_delay(delay, attempts)
          if attempts < @config.retries && wait <= @timeout
            sleep(wait)
            attempts += 1
            next
          end
        end
        raise Clients::HTTPError unless code.between?(200, 299)
        raise Clients::HTTPError if @bulk && JSON.parse(response)["errors"] != false
        raise Clients::HTTPError if @format == :splunk && JSON.parse(response)["code"] != 0

        break
      end
    end
  end
end
