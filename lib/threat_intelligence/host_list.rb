# frozen_string_literal: true

module ThreatIntelligence
  class HostList
    def initialize(values)
      @exact = Set.new
      @ranges = Set.new
      values.each do |entry|
        value = entry.strip
        if value.include?("/")
          @ranges << Target.network(value)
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
      !!address && @ranges.any? { |range| range.include?(address) }
    end
  end
end
