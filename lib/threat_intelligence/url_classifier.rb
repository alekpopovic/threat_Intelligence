# frozen_string_literal: true

module ThreatIntelligence
  class URLClassifier
    def initialize(config: ThreatIntelligence.config)
      @config = config
    end

    def classify(url)
      uri = Target.url(url)
      return { classification: "invalid", risk_score: nil, error: "Invalid HTTP(S) URL" } unless uri

      host = uri.hostname.downcase
      signals = {}
      signals["IP address in URL"] = 35 if Target.ip(host)
      signals["Suspicious TLD"] = 15 if host.match?(/\.(tk|ml|ga|cf|gq)\z/)
      signals["URL shortener"] = 25 if host.match?(/(?:\A|\.)(?:bit\.ly|tinyurl\.com|goo\.gl)\z/)
      signals["Long URL"] = 15 if url.length > 100
      signals["Multiple subdomains"] = 10 if host.count(".") > 4
      signals["Suspicious keywords"] = 25 if "#{host}#{uri.path}".match?(/\b(phish|phishing|hack|crack|virus|malware|trojan)\b/i)
      signals["Non-standard port"] = 10 unless [80, 443].include?(uri.port)
      registered = PublicSuffix.domain(host) unless Target.ip(host)
      label = (registered || host).split(".").first
      unicode = Addressable::IDNA.to_unicode(label)
      signals["Mixed scripts"] = 35 if unicode.match?(/\p{Latin}/) && unicode.match?(/[\p{Cyrillic}\p{Greek}]/)
      skeleton = unicode.tr("аеорсхуіο", "aeopcxyio")
      if @config.brands.any? { |brand| brand != unicode && similar?(skeleton, brand) }
        signals["Similar to protected brand"] = 35
      end
      signals["High entropy label"] = 15 if label.length >= 16 && entropy(label) >= 3.7
      if uri.query && URI.decode_www_form(uri.query).any? { |k, v| k.match?(/\A(next|redirect|return_url)\z/i) && v.match?(%r{\Ahttps?://}i) }
        signals["External redirect parameter"] = 15
      end
      score = [signals.sum { |key, weight| @config.signal_weights.fetch(key, weight) }, 100].min
      {
        url: Target.redact(uri, hide_path: @config.redact_paths),
        classification: score >= 25 ? "suspicious" : "no_strong_indicators",
        risk_score: score,
        indicators: signals.keys,
        domain: host,
        registered_domain: registered,
        protocol: uri.scheme,
        path_segments: uri.path.split("/").reject(&:empty?).size,
      }
    end

    private

    def entropy(label)
      label.chars.tally.values.sum do |count|
        p = count.fdiv(label.length)
        -p * Math.log2(p)
      end
    end

    def similar?(a, b)
      return false if (a.length - b.length).abs > 1
      return a.chars.zip(b.chars).count { |left, right| left != right } <= 1 if a.size == b.size

      short, long = [a, b].sort_by(&:length)
      long.size.times.any? { |i| long[0...i] + long[(i + 1)..] == short }
    end
  end
end
