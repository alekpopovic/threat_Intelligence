# frozen_string_literal: true

module ThreatIntelligence
  class URLClassifier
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
      score = [signals.values.sum, 100].min
      {
        url: Target.redact(uri),
        classification: score >= 25 ? "suspicious" : "no_strong_indicators",
        risk_score: score,
        indicators: signals.keys,
        domain: host,
        protocol: uri.scheme,
        path_segments: uri.path.split("/").reject(&:empty?).size,
      }
    end
  end
end
