# frozen_string_literal: true

module ThreatIntelligence
  class NetworkIndex
    def initialize
      @families = { 32 => Hash.new, 128 => Hash.new }
    end

    def add(range, value = true)
      bits = range.ipv4? ? 32 : 128
      shift = bits - range.prefix
      (@families[bits][shift] ||= Hash.new)[range.to_i >> shift] = value
    end

    def matches(address)
      return [] unless address

      number = address.to_i
      @families[address.ipv4? ? 32 : 128].filter_map { |shift, bucket| bucket[number >> shift] }
    end

    def empty?
      @families.values.all?(&:empty?)
    end
  end
end
