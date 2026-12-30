# frozen_string_literal: true

module ThreatIntelligence
  # Explicit adapters for host-owned transports. Tickets never include targets or notes.
  class Integrations
    def initialize(transports = {})
      @transports = transports
    end

    # Return a description without exposing host transports.
    def inspect
      "#<ThreatIntelligence::Integrations>"
    end

    def notify(channel, item, project: nil)
      kind = item.fetch("kind")
      priority = item.fetch("priority")
      status = item.fetch("status")
      id = Integer(item.fetch("id"))
      raise ArgumentError unless [kind, priority, status].all? { |field| field.match?(/\A[a-z_]{1,32}\z/) }

      text = "Threat Intelligence #{kind} ##{id} · #{priority} · #{status}"
      message = case channel
      when :slack then { text: text }
      when :teams
        card = { type: "AdaptiveCard", version: "1.4", body: [{ type: "TextBlock", text: text, wrap: true }] }
        { type: "message", attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: card }] }
      when :email then { subject: "Intelligence review ##{id}", body: text }
      when :jira
        raise ArgumentError unless project.to_s.match?(/\A[A-Z][A-Z0-9_]{1,30}\z/)

        { fields: { project: { key: project }, summary: text, issuetype: { name: "Task" } } }
      when :servicenow then { short_description: text }
      when :webhook then { id: id, status: status, priority: priority, kind: kind }
      else raise ArgumentError
      end
      @transports.fetch(channel).call(message)
    end

    # Stream redacted records to a private temporary file and submit one object.
    def archive(rows, client:, bucket:, format: "ecs", max_bytes: 50_000_000)
      raise ArgumentError unless %w[ecs ocsf].include?(format)

      Tempfile.create("ti-export") do |file|
        rows.each do |row|
          EventExport.new.stream([row], file, format)
          raise ArgumentError if file.pos > max_bytes
        end
        file.rewind
        digest = Digest::SHA256.file(file.path).hexdigest
        key = "threat-intelligence/#{format}/#{digest}.jsonl"
        client.put_object(bucket: bucket, key: key, body: file, content_type: "application/x-ndjson")
        key
      end
    end
  end
end
