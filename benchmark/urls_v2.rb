# frozen_string_literal: true

# Independent synthetic scenarios on reserved names. Labels describe expected
# warnings, not verified malicious or benign sites.
module URLsV2
  class << self
    def rows
      rows = []
      brands.each_with_index do |brand, i|
        5.times do |n|
          path = %w[news archive articles help reference][n]
          topic = %w[weather hiking virus malware phishing][n]
          rows << sample("education", "ordinary", "#{brand}.example/#{path}/#{topic}")
          rows << sample("search", "ordinary", "#{brand}.test/search?q=#{topic}&page=#{i + 1}")
          rows << sample("international", "ordinary", "bücher-#{brand}.example/#{path}")
          chars = brand.chars
          index = (n...chars.length - 1).find { |j| chars[j] != chars[j + 1] } || 0
          chars[index], chars[index + 1] = chars[index + 1], chars[index]
          rows << sample("transposition", "suspicious", "#{chars.join}.test/#{path}")
          suffix = %w[account login secure billing portal][n]
          rows << sample("brand", "suspicious", "#{brand}-#{suffix}.example/")
        end
      end
      rows
    end

    def brands
      %w[luna mira alto vela pine coral river maple].product(
        %w[cloud book desk sky card lab house pay bank shop key hub]
      ).map(&:join)
    end

    private

    def sample(group, label, url)
      { "group" => group, "label" => label, "url" => "https://#{url}" }
    end
  end
end
