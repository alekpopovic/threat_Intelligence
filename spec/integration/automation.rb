# frozen_string_literal: true

require "threat_intelligence/automation"
require "tmpdir"

ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Migration.verbose = false
root = File.join(File.dirname($LOADED_FEATURES.find { |f| f.end_with?("/rails/automation.rb") }), "migrations")
ActiveRecord::MigrationContext.new(root).up

# Return in-memory fixtures only.
class FixtureHTTP
  attr_accessor :response
  attr_reader :request_headers

  def request(request)
    @request_headers = request.to_hash
    yield response
  end
end

class FeedResponse < Hash
  attr_accessor :code, :content

  def read_body
    yield content
  end
end

http = FixtureHTTP.new
Net::HTTP.define_singleton_method(:start) { |*, **, &block| block.call(http) }
key = OpenSSL::PKey.generate_key("ED25519")
sync = ThreatIntelligence::FeedSync
Dir.mktmpdir do |dir|
  sync.sources = { ["one", "sample"] => { url: "https://feeds.example.org/fixture.csv", directory: dir, public_key: key.public_to_pem, keep: 2 } }
  feed = sync.new("one", "sample")
  response = http.response = FeedResponse.new
  response.code = "200"
  response["ETag"] = "abc"
  versions = []
  3.times do |index|
    response.content = "type,value\ndomain,item#{index}.example.org\n"
    digest = Digest::SHA256.hexdigest(response.content)
    response["X-Feed-Signature"] = Base64.strict_encode64(key.sign(nil, "threat-intelligence-feed-v1:#{digest}"))
    raise unless feed.sync == "active"

    versions << File.readlink(feed.path).delete_suffix(".jsonl")
  end
  response.code = "304"
  raise unless feed.sync == "unchanged" && http.request_headers["if-none-match"] == ["abc"]
  response.code = "200"
  response.content = "bad"
  begin
    feed.sync
    raise "Invalid signature accepted"
  rescue IOError
    raise unless File.exist?(File.join(File.dirname(feed.path), "quarantine.bin")) && File.read(feed.path).include?("item2")
  end
  raise if File.exist?(File.join(File.dirname(feed.path), "#{versions.first}.jsonl"))
  feed.rollback(versions[1])
  raise unless File.read(feed.path).include?("item1")
  puts "Signed synchronization, conditional HTTP, bounded retention, quarantine and rollback passed"
end
