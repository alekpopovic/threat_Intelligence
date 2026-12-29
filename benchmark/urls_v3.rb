# frozen_string_literal: true

module URLsV3
  class << self
    def brands
      %w[cedar ember birch misty swift amber fable north lunar delta].product(
        %w[bay dock post fern pond]
      ).map(&:join)
    end

    def rows
      brands.flat_map do |brand|
        20.times.flat_map do |i|
          tld = i.even? ? "example" : "test"
          host = "#{brand}.#{tld}"
          category = %w[guides tutorials docs library learn][i % 5]
          word = %w[malware virus trojan phishing][i / 5]
          suffix = %w[verify account billing signin recovery][i % 5]
          path = "/item-#{i}"
          [
            row("official", false, "help.#{host}#{path}"),
            row("education", false, "#{host}/#{category}/#{word}"),
            row("international", false, "čitanje-#{host}#{path}"),
            row("search", false, "#{host}/search?q=#{word}&n=#{i}"),
            row("redirect", false, "#{host}/?next=https://#{host}#{path}"),
            row("brand", true, "#{brand}-#{suffix}.#{tld}#{path}"),
            row("mixed", true, "а#{host}#{path}"),
            row("keyword", true, "#{host}#{path}/#{word}"),
            row("substitution", true, "#{host[0]}z#{host[2..]}#{path}"),
            row("affix", true, "#{suffix}-#{host}#{path}"),
          ]
        end
      end
    end

    private

    def row(group, warning, url)
      { "group" => group, "label" => warning ? "suspicious" : "ordinary", "url" => "https://#{url}" }
    end
  end
end
