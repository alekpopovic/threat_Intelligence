# frozen_string_literal: true

module ThreatIntelligence
  # Match normalized hosts and network ranges for local policy.
  class HostList
    def initialize(values)
      @exact = Set.new
      @ranges = NetworkIndex.new
      values.each do |entry|
        value = entry.strip
        if value.include?("/")
          @ranges.add(Target.network(value))
        else
          host = Target.policy_host(value)
          raise ArgumentError, "Invalid policy entry" unless Target.ip(host) || Target.domain?(host) || Target::LABEL.match?(host)

          @exact << host
        end
      end
    end

    def include?(host)
      return true if @exact.include?(host)
      return false if @ranges.empty?

      address = Target.ip(host)
      @ranges.matches(address).any?
    end
  end
end
