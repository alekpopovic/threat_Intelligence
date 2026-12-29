# frozen_string_literal: true

require "threat_intelligence"
require "json_schemer"
require "stringio"

validator = JSONSchemer.schema(JSON.parse(File.read(ThreatIntelligence::Result::SCHEMA_PATH)))
config = ThreatIntelligence::Config.new
config.offline = true
config.blocklist = ["example.test"]
rows = ThreatIntelligence.with_service(config: config) { |s| s.bulk_analyze(["invalid", "example.test", "https://other.test/"]) }
generator = ThreatIntelligence::ReportGenerator.new
stream = StringIO.new
generator.stream(rows, stream, format: :json)
documents = [stream.string, generator.generate(rows), *rows.map { |row| generator.generate(row) },
             *generator.generate(rows, format: :jsonl).lines]
documents.each do |document|
  errors = validator.validate(JSON.parse(document)).to_a
  raise errors.inspect unless errors.empty?
end
invalid = JSON.parse(rows.last.to_json)
invalid["reputation"]["confidence"] = 101
raise "Accepted invalid confidence" if validator.valid?(invalid)
