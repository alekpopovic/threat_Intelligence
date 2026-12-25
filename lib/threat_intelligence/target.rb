# frozen_string_literal: true

module ThreatIntelligence
  module Target
    LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i

    class << self
      def ip(value)
        return if value.match?(%r{[/%\[\]]})

        IPAddr.new(value).native
      rescue IPAddr::InvalidAddressError
        nil
      end

      def local?(address)
        address.private? || address.loopback? || address.link_local? || address.to_i.zero?
      end

      def domain?(value)
        labels = value.split(".", -1)
        value.bytesize <= 253 && labels.size >= 2 && labels.last.match?(/[a-z]/i) &&
          labels.all? { |label| LABEL.match?(label) }
      end

      def private_host?(host, config)
        addr = ip(host)
        return local?(addr) if addr

        config.internal_suffixes.any? { |suffix| host == suffix || host.end_with?(".#{suffix}") }
      end

      def redact(uri)
        clean = uri.dup
        clean.query = nil
        clean.fragment = nil
        clean.to_s
      end

      def url(value)
        uri = URI.parse(value)
        return unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && (1..65535).cover?(uri.port)
        return unless domain?(uri.hostname) || ip(uri.hostname)

        uri
      rescue URI::Error, ArgumentError
        nil
      end
    end
  end
end
