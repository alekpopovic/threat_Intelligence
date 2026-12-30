# frozen_string_literal: true

module ThreatIntelligence
  # Local URL warning rules. An absence of warnings cannot establish safety.
  class URLClassifier
    # Version of the local lexical rules.
    VERSION = "2.1"

    # Decode percent escapes while preserving literal plus signs on all supported Ruby versions.
    PATH_PARSER = URI::RFC2396_Parser.new

    def initialize(config: ThreatIntelligence.config)
      @config = config
    end

    # Return local signals without requesting the target URL.
    def classify(url)
      uri = Target.url(url)
      return { classification: "invalid", risk_score: nil, error: "Invalid HTTP(S) URL" } unless uri

      host = uri.hostname.to_s.downcase
      # @type var signals: Hash[String, Integer]
      signals = {}
      signals["IP address in URL"] = 35 if Target.ip(host)
      signals["Suspicious TLD"] = 15 if host.match?(/\.(tk|ml|ga|cf|gq)\z/)
      signals["URL shortener"] = 25 if host.match?(/(?:\A|\.)(?:bit\.ly|tinyurl\.com|goo\.gl)\z/)
      signals["Long URL"] = 15 if url.length > 100
      signals["Multiple subdomains"] = 10 if host.count(".") > 4
      keyword = /\b(phish|phishing|hack|crack|virus|malware|trojan)\b/i
      path = PATH_PARSER.unescape(uri.path.to_s).scrub.unicode_normalize(:nfkc)
      if host.match?(keyword) || path.match?(keyword)
        educational = !host.match?(keyword) && educational_path?(path)
        signals["Suspicious keywords"] = educational ? 10 : 25
      end
      signals["Non-standard port"] = 10 unless [80, 443].include?(uri.port)
      registered = PublicSuffix.domain(host) unless Target.ip(host)
      label = (registered || host).split(".").first
      # Treat cleartext account paths as warnings even on familiar hosts.
      login = /(?:\A|[.\/_-])(?:log-?in|sign-?in|password|webmail|auth|account|verification|verify)(?:[.\/_-]|\z)/i
      credential_path = path.match?(login) && !educational_path?(path)
      if uri.scheme == "http" && (credential_path || host.match?(login))
        signals["Unencrypted account access"] = 25
      end
      if registered
        prefix = host.delete_suffix(registered)
        tenant = !prefix.empty? && prefix != "www."
        unusual = host.count("0-9") >= 4 || host.count("-") >= 2
        if tenant && unusual && (credential_path || prefix.match?(login))
          signals["Account prompt on complex host"] = 25
        end
        if @config.expanded_warnings && tenant && !host.include?("xn--")
          signals["Complex hostname with subdomain"] = 25 if unusual
          signals["Nested subdomains over HTTP"] = 25 if uri.scheme == "http" && prefix.count(".") >= 2
        end
        if prefix.match?(/(?:\A|\.)[a-z0-9-]+\.(?:com|org|net|co\.uk|gov|edu)\./)
          signals["Embedded domain in subdomain"] = 25
        end
        if label.include?("-") && label.match?(login) && !label.start_with?("xn--")
          signals["Account prompt in hyphenated domain"] = 25
        end
        if (label.count("-") >= 3 || label.count("0-9") >= 5) && !label.start_with?("xn--")
          signals["Dense digits or separators in domain"] = 15
          signals["Account path on unusual domain"] = 10 if credential_path
        end
      end
      unicode = unicode_label(label)
      signals["Mixed scripts"] = 35 if host.split(".").any? { |part| part.start_with?("xn--") && mixed?(unicode_label(part)) }
      skeleton = unicode.tr("аеорсхуіοαερκτ", "aeopcxyioaepkt")
      brands = @config.brands.map { |name| unicode_label(name) }
      if !brands.include?(unicode) && brands.any? { |brand| imitates?(unicode, skeleton, brand) }
        signals["Similar to protected brand"] = 35
      end
      signals["High entropy label"] = 15 if unicode.length >= 16 && entropy(unicode) >= 3.7
      if uri.query && URI.decode_www_form(uri.query).any? { |k, v| k.match?(/\A(next|redirect|return_url)\z/i) && external_redirect?(host, v) }
        signals["External redirect parameter"] = 15
      end
      model = @config.signal_model
      signals["Local signal model"] = 25 if model&.warning?(signals.keys)
      signals.each { |key, weight| signals[key] = @config.signal_weights.fetch(key, weight) }
      score = [signals.values.sum, 100].min
      {
        version: [VERSION, @config.expanded_warnings ? "expanded" : "default", model&.version].compact.join("/"),
        url: @config.privacy.display_url(uri),
        classification: score >= 25 ? "suspicious" : "no_strong_indicators",
        risk_score: score,
        indicators: signals.keys,
        signal_weights: signals,
        domain: host,
        registered_domain: registered,
        protocol: uri.scheme,
        path_segments: uri.path.to_s.split("/").reject(&:empty?).size,
      }
    end

    private

    def educational_path?(path)
      parts = path.downcase.split("/").reject(&:empty?)
      parts.shift if parts.first&.match?(/\A[a-z]{2}(?:-[a-z]{2})?\z/)
      return false unless parts.size >= 2 && parts.first.match?(/\A(?:training|workshops?|tutorials?|courses?|articles|library|docs|education|help|reference|guides|learn|lessons?|glossary)\z/)

      parts.none? { |part| part.match?(/\A(?:download|login|signin|password|verify|\.\.)\z|\.(?:exe|msi|scr|bat|zip)\z/) }
    end

    def unicode_label(label)
      return label.downcase if label.ascii_only? && !label.start_with?("xn--")

      Addressable::IDNA.to_unicode(label).unicode_normalize(:nfkc).downcase
    rescue ArgumentError, RangeError
      label.downcase
    end

    def mixed?(label)
      [/\p{Latin}/, /\p{Cyrillic}/, /\p{Greek}/].count { |script| label.match?(script) } > 1
    end

    def external_redirect?(host, value)
      destination = Target.url(value)
      destination && destination.hostname != host
    end

    def entropy(label)
      label.chars.tally.values.sum do |count|
        p = count.fdiv(label.length)
        -p * Math.log2(p)
      end
    end

    def imitates?(label, skeleton, brand)
      return false if label == brand
      return true if similar?(skeleton, brand)

      terms = skeleton.split("-")
      actions = %w[support login secure verify account billing portal signin password recovery reset]
      return true if terms.include?(brand) && (terms & actions).any?

      actions.include?(skeleton.delete_prefix(brand)) && skeleton.start_with?(brand) ||
        (skeleton.end_with?(brand) && actions.include?(skeleton.delete_suffix(brand)))
    end

    def similar?(a, b)
      return false if (a.length - b.length).abs > 1
      if a.size == b.size
        changed = a.size.times.select { |i| a[i] != b[i] }
        return true if changed.size <= 1

        return false unless changed.size == 2
        i = changed.fetch(0)
        j = changed.fetch(1)
        return j == i + 1 && a[i] == b[j] && a[j] == b[i]
      end

      short = a.size < b.size ? a : b
      long = a.size < b.size ? b : a
      long.size.times.any? { |i| long[0...i].to_s + long[(i + 1)..].to_s == short }
    end
  end
end
