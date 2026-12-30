# frozen_string_literal: true

# Labels express expected warnings. All hosts are reserved for testing.
module URLsV5
  class << self
    def brands
      %w[walnut pine lilac cobalt quartzite aurora velvet violet meadow spruce].product(
        %w[brook trail harbour island fields]
      ).map(&:join)
    end

    def rows
      Enumerator.new do |out|
        random = Random.new(54_701)
        brands.each do |brand|
          200.times do |i|
            host = "#{brand}.test"
            slug = "#{i}-#{random.rand(1_000_000)}"
            keyword = %w[phishing malware virus trojan].sample(random: random)
            action = %w[billing support account secure signin].sample(random: random)
            lesson = %w[training education guides tutorial courses].sample(random: random)
            samples = {
              local: "prod.#{host}/#{slug}?q=#{keyword}",
              translated: "књиге.#{host}/#{slug}",
              library: "#{host}/#{lesson}/#{slug}/#{keyword}",
              branded: "#{host}/#{action}/#{slug}",
              external: "#{host}/#{slug}?redirect=https%3A%2F%2Fdocs.example",
              prefix: "#{action}-#{host}/#{slug}",
              adjacent: "#{brand[0]}#{brand[2]}#{brand[1]}#{brand[3..]}.test/#{slug}",
              homograph: "mаil.#{host}/#{slug}",
              term: "#{host}/#{slug}/#{keyword}",
              suffix: "#{brand}#{action}.invalid/#{slug}",
            }
            samples.each do |group, value|
              ordinary = [:local, :translated, :library, :branded, :external].include?(group)
              out << { "url" => "https://#{value}", "label" => ordinary ? "ordinary" : "suspicious", "group" => group.to_s }
            end
          end
        end
      end
    end
  end
end
