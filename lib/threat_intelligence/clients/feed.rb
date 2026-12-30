# frozen_string_literal: true

require_relative "feeds/urlhaus"
require_relative "feeds/malwarebazaar"
require_relative "feeds/threatfox"
require_relative "feeds/phishtank"
require_relative "feeds/safe_browsing"
require_relative "feeds/otx"
require_relative "feeds/greynoise"
require_relative "feeds/misp"
require_relative "feeds/spamhaus"

module ThreatIntelligence
  # Provider adapters and shared transport errors.
  module Clients
    # Dispatch opt-in feed lookups to individual provider adapters.
    class Feed < BaseAPI
      # Map provider names to lookup implementations.
      ADAPTERS = {
        urlhaus: Feeds::URLhaus,
        malwarebazaar: Feeds::MalwareBazaar,
        threatfox: Feeds::ThreatFox,
        phishtank: Feeds::PhishTank,
        safe_browsing: Feeds::SafeBrowsing,
        otx: Feeds::OTX,
        greynoise: Feeds::GreyNoise,
        misp: Feeds::MISP,
        spamhaus: Feeds::Spamhaus,
      }.freeze

      # Indicator types supported by each optional adapter.
      TYPES = {
        urlhaus: [:url], phishtank: [:url], safe_browsing: [:url],
        threatfox: [:domain, :url], malwarebazaar: [:hash], greynoise: [:ip],
        otx: [:ip, :domain, :hash], misp: [:ip, :domain, :hash, :url], spamhaus: [:ip, :domain],
      }.freeze

      def initialize(config:, provider:)
        extend(ADAPTERS.fetch(provider))
        super
        @options = @config.provider_options.fetch(@provider)
        @key = @options[:key]
      end

      def lookup(type, value)
        raise ArgumentError, "Unsupported indicator type" unless TYPES.fetch(@provider).include?(type)
        return { error: "Provider disabled or missing key", status: "disabled" } unless @config.enabled?(@provider)
        return {} if @config.offline

        digest = Digest::SHA256.hexdigest([@key, @options[:endpoint], value].to_json)
        fetch_with_cache("#{@provider}:#{type}:#{digest}") do
          fetch_evidence(type, value)
        end
      end

      private

      def match(found)
        { matched: !!found, reputation_score: found ? 0 : nil }
      end

      def post(endpoint, headers, payload, form: false)
        mime = form ? "application/x-www-form-urlencoded" : "application/json"
        body = form ? URI.encode_www_form(payload) : JSON.generate(payload)
        request_json(URI(endpoint), headers.merge("Content-Type" => mime), body: body)
      end

      def records!(rows, field)
        unless rows.is_a?(Array) && rows.all? { |row| row.is_a?(Hash) && row[field].is_a?(String) && !row[field].empty? }
          raise InvalidResponseError, "Invalid provider records"
        end

        rows
      end
    end
  end
end
