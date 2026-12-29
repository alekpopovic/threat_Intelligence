# frozen_string_literal: true

require "threat_intelligence"

def measure_elapsed
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  yield
  Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
end

[1000, 10_000, 100_000].each do |size|
  index = ThreatIntelligence::NetworkIndex.new
  build = measure_elapsed { size.times { |i| index.add(IPAddr.new(i << 8, Socket::AF_INET).mask(24)) } }
  address = IPAddr.new((size - 1) << 8, Socket::AF_INET)
  lookup = measure_elapsed { 10_000.times { raise unless index.matches(address).any? } }
  puts JSON.generate(prefixes: size, build_seconds: build, lookups_per_second: (10_000 / lookup).round)
end
