# frozen_string_literal: true

module ThreatIntelligence
  # Normalize and validate user inputs before lookup.
  module Target
    # Pattern for a single ASCII hostname label.
    LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i

    # Special address ranges excluded from public lookups.
    NON_PUBLIC = %w[0.0.0.0/8 100.64.0.0/10 192.0.2.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001:db8::/32 ff00::/8].map { |range| IPAddr.new(range) }.freeze

    class << self
      # Parse a literal IP address or return nil.
      def ip(value)
        return if value.match?(%r{[/%\[\]]})

        IPAddr.new(value).native
      rescue IPAddr::InvalidAddressError
        nil
      end

      def local?(address)
        address.private? || address.loopback? || address.link_local? || address.to_i.zero? || NON_PUBLIC.any? { |range| range.include?(address) }
      end

      # Lowercase a domain, remove a trailing dot and encode international labels.
      def normalize(value)
        value = value.downcase.delete_suffix(".")
        value.ascii_only? ? value : Addressable::IDNA.to_ascii(value)
      rescue ArgumentError, RangeError
        ""
      end

      # Parse a CIDR range and reject host bits in the network address.
      def network(value)
        literal, prefix = value.split("/", 2)
        raise ArgumentError, "Invalid CIDR" unless literal && ip(literal) && prefix&.match?(/\A\d{1,3}\z/)

        address = IPAddr.new(literal)
        bits = prefix.to_i
        if address.ipv4_mapped?
          raise ArgumentError, "Invalid mapped prefix" if bits < 96

          address = address.native
          bits -= 96
        end
        network = address.mask(bits)
        raise ArgumentError, "CIDR has host bits set" unless network == address

        network
      rescue IPAddr::Error
        raise ArgumentError, "Invalid CIDR"
      end

      # Canonicalize an address or domain for policy comparison.
      def policy_host(value)
        host = normalize(value.strip)
        ip(host)&.to_s || host
      end

      def domain?(value)
        labels = value.split(".", -1)
        value.bytesize <= 253 && labels.size >= 2 && labels.last.match?(/[a-z]/i) &&
          labels.all? { |label| LABEL.match?(label) }
      end

      def private_host?(host, config)
        addr = ip(host)
        return local?(addr) if addr

        config.internal_suffixes.any? { |suffix| host == suffix.downcase || host.end_with?(".#{suffix.downcase}") }
      end

      def job_host(target)
        value = target.to_s.strip
        host = if value.match?(%r{\Ahttps?://}i)
          url(value)&.hostname
        else
          value.split("@", -1).last
        end
        raise ArgumentError, "Invalid job host" unless host

        normalized = ip(host)&.to_s || normalize(host)
        raise ArgumentError, "Invalid job host" unless ip(normalized) || domain?(normalized)

        normalized
      end

      # Remove the query string and fragment and optionally replace the path.
      def redact(uri, hide_path: false)
        clean = uri.dup
        clean.path = "/" if hide_path
        clean.query = nil
        clean.fragment = nil
        clean.to_s
      end

      # Parse an HTTP or HTTPS URL with a valid host and no credentials.
      def url(value)
        return if value.match?(/[[:cntrl:]\\]/)

        unless value.ascii_only?
          parsed = Addressable::URI.parse(value)
          return unless parsed.host && !parsed.userinfo

          parsed.host = normalize(parsed.host)
          value = parsed.normalize.to_s
        end
        uri = URI.parse(value)
        return unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && (1..65535).cover?(uri.port)
        host = policy_host(uri.hostname.to_s)
        return unless domain?(host) || ip(host)

        uri.hostname = host
        uri.normalize
      rescue URI::Error, ArgumentError, Addressable::URI::InvalidURIError
        nil
      end
    end
  end
end
