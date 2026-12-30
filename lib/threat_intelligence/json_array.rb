# frozen_string_literal: true

module ThreatIntelligence
  # Frame one object at a time. JSON.parse validates the individual document.
  class JSONArray
    def initialize(path, limit: nil)
      @path = path
      @limit = limit
    end

    def each
      state = :start
      depth = 0
      quoted = escaped = false
      record = String.new(encoding: Encoding::BINARY)
      File.open(@path, "rb") do |file|
        file.each_byte do |byte|
          if depth.positive?
            record << byte
            raise ArgumentError if @limit && record.bytesize > @limit
            if escaped
              escaped = false
            elsif quoted && byte == 92
              escaped = true
            elsif byte == 34
              quoted = !quoted
            elsif !quoted
              depth += 1 if byte == 123
              depth -= 1 if byte == 125
            end
            if depth.zero?
              yield JSON.parse(record.force_encoding(Encoding::UTF_8))
              record = String.new(encoding: Encoding::BINARY)
              state = :separator
            end
            next
          end
          next if [9, 10, 13, 32].include?(byte)

          if state == :start && byte == 91
            state = :first
          elsif [:first, :value].include?(state) && byte == 123
            record << byte
            depth = 1
          elsif state == :separator && byte == 44
            state = :value
          elsif [:first, :separator].include?(state) && byte == 93
            state = :done
          else
            raise ArgumentError
          end
        end
      end
      raise ArgumentError unless state == :done && depth.zero?
    end
  end
end
