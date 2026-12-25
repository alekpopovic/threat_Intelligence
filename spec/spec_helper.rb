# frozen_string_literal: true

require "simplecov"
SimpleCov.start do
  add_filter "/spec/"
  track_files "lib/**/*.rb"
end
require "webmock/rspec"
require "vcr"
WebMock.disable_net_connect!
VCR.configure do |vcr|
  vcr.hook_into(:webmock)
  vcr.cassette_library_dir = "spec/fixtures/cassettes"
  vcr.default_cassette_options = { record: :none }
  vcr.ignore_request { true } unless ENV["REPLAY"]
end

require "threat_intelligence"

RSpec.configure do |config|
  config.example_status_persistence_file_path = ".rspec_status"
  config.disable_monkey_patching!
  config.expect_with(:rspec) do |c|
    c.syntax = :expect
  end
end
