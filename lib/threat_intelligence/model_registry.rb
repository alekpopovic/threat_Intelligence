# frozen_string_literal: true

require "date"

module ThreatIntelligence
  # Signed, content-addressed local model snapshots in an operator-owned directory.
  class ModelRegistry
    def initialize(directory, public_key:)
      @dir = directory
      @verifier = FeedReader.verifier(public_key)
    end

    def publish(model, signing_key:, dataset:, cutoff:)
      raise ArgumentError unless dataset.match?(/\A[0-9a-f]{64}\z/)

      date = Date.iso8601(cutoff)
      body = JSON.generate(parameters: model.parameters, dataset: dataset, cutoff: date.iso8601)
      digest = Digest::SHA256.hexdigest(body)
      signature = signing_key.sign(nil, "threat-intelligence-model-v1:#{digest}")
      raise ArgumentError unless @verifier.verify(nil, signature, "threat-intelligence-model-v1:#{digest}")

      write("#{digest}.json", JSON.generate(body: body, signature: Base64.strict_encode64(signature)))
      activate(digest)
      digest
    end

    # Activate or roll back to an intact version, leaving existing services untouched.
    def activate(digest)
      model = SignalModel.restore(read(digest).fetch("parameters"))
      write("current", digest)
      model
    end

    # Verify the active snapshot before constructing a model.
    def current
      digest = File.read(File.join(@dir, "current"))
      SignalModel.restore(read(digest).fetch("parameters"))
    end

    # Report verified cohort identity, cutoff, sample counts and threshold.
    def metadata(digest)
      data = read(digest)
      data.slice("dataset", "cutoff").merge(data.fetch("parameters").slice("version", "sample_counts", "threshold"))
    end

    private

    def read(digest)
      raise ArgumentError unless digest.match?(/\A[0-9a-f]{64}\z/)

      envelope = JSON.parse(File.binread(File.join(@dir, "#{digest}.json")))
      body = envelope.fetch("body")
      signature = Base64.strict_decode64(envelope.fetch("signature"))
      unless Digest::SHA256.hexdigest(body) == digest && @verifier.verify(nil, signature, "threat-intelligence-model-v1:#{digest}")
        raise ArgumentError, "Invalid model signature"
      end

      JSON.parse(body)
    end

    def write(name, data)
      Tempfile.create("model", @dir) do |file|
        file.write(data)
        file.flush
        file.fsync
        File.rename(file.path, File.join(@dir, name))
      end
    end
  end
end
