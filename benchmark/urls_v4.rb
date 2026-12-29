# frozen_string_literal: true

module URLsV4
  class << self
    def brands
      %w[alpine coral zephyr horizon quartz].product(%w[grove light ridge crest vale]).map(&:join)
    end

    def rows
      brands.flat_map do |brand|
        200.times.flat_map do |n|
          host = "#{brand}.invalid"
          path = "/#{n}/#{%w[news finance travel inbox catalog][n % 5]}"
          lesson = %w[articles courses docs reference training][n % 5]
          action = %w[password secure reset verify billing][n % 5]
          [
            row(:translated, false, "παράδειγμα.#{host}#{path}"),
            row(:catalog, false, "store.#{host}#{path}?topic=virus"),
            row(:lesson, false, "#{host}/#{lesson}/malware#{path}"),
            row(:encoded, false, "#{host}#{path}?next=%2Fhome"),
            row(:community, false, "#{brand}-community.invalid#{path}"),
            row(:compact, true, "#{brand}#{action}.invalid#{path}"),
            row(:mixed, true, "pаy.#{host}#{path}"),
            row(:literal, true, "192.0.2.#{brands.index(brand) + 1}#{path}"),
            row(:encoded_term, true, "#{host}#{path}/%74rojan"),
            row(:swap, true, "#{brand[0]}#{brand[2]}#{brand[1]}#{brand[3..]}.invalid#{path}"),
          ]
        end
      end
    end

    private

    def row(group, warning, url)
      { "group" => group.to_s, "label" => warning ? "suspicious" : "ordinary", "url" => "https://#{url}" }
    end
  end
end
