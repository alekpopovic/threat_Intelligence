# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    class Feed < BaseAPI
      TYPES = {
        urlhaus: [:url], phishtank: [:url], safe_browsing: [:url],
        threatfox: [:domain, :url], malwarebazaar: [:hash], greynoise: [:ip],
        otx: [:ip, :domain, :hash], misp: [:ip, :domain, :hash, :url], spamhaus: [:ip, :domain],
      }.freeze

      def initialize(config:, provider:)
        super
        @options = @config.provider_options.fetch(@provider)
        @key = @options[:key]
      end

      def lookup(type, value)
        return { error: "API key not configured", status: "disabled" } if @key.to_s.empty?
        return {} if @config.offline

        digest = Digest::SHA256.hexdigest([@key, @options[:endpoint], value].to_json)
        fetch_with_cache("#{@provider}:#{type}:#{digest}") do
          case @provider
          when :urlhaus, :threatfox, :malwarebazaar then abuse_feed(value)
          when :phishtank then phishtank(value)
          when :safe_browsing then safe_browsing(value)
          when :otx then otx(type, value)
          when :greynoise then greynoise(value)
          when :misp then misp(value)
          when :spamhaus then spamhaus(type, value)
          end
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
          raise APIError, "Invalid provider records"
        end

        rows
      end

      def abuse_feed(value)
        headers = { "Auth-Key" => @key }
        response = case @provider
        when :urlhaus
          post("https://urlhaus-api.abuse.ch/v1/url/", headers, { url: value }, form: true)
        when :malwarebazaar
          post("https://mb-api.abuse.ch/api/v1/", headers, { query: "get_info", hash: value }, form: true)
        when :threatfox
          post("https://threatfox-api.abuse.ch/api/v1/", headers,
            { query: "search_ioc", search_term: value, exact_match: true })
        end
        case response["query_status"]
        when "ok"
          if @provider == :urlhaus
            raise APIError, "Invalid URL status" unless %w[online offline unknown].include?(response["url_status"])

            return match(response["url_status"] == "online")
          end
          field = @provider == :threatfox ? "ioc" : "sha256_hash"
          match(records!(response["data"], field).any?)
        when "no_results", "hash_not_found", "no_result" then match(false)
        else raise APIError, "Unexpected provider status"
        end
      end

      def phishtank(value)
        result = post("https://checkurl.phishtank.com/checkurl/", { "User-Agent" => "threat-intelligence-ruby/#{VERSION}" },
          { url: value, app_key: @key, format: "json" }, form: true)["results"]
        raise APIError, "Invalid PhishTank response" unless result.is_a?(Hash)
        return match(false) if result["in_database"] == false

        flags = result.values_at("verified", "valid")
        unless result["in_database"] == true && flags.all? { |v| [true, false, "y", "n"].include?(v) }
          raise APIError, "Invalid PhishTank flags"
        end

        match(flags.all? { |v| [true, "y"].include?(v) })
      end

      def safe_browsing(value)
        uri = URI("https://safebrowsing.googleapis.com/v5/urls:search")
        uri.query = URI.encode_www_form(urls: value)
        response = request_json(uri, { "X-Goog-Api-Key" => @key })
        ttl = response["cacheDuration"]
        unless ttl.is_a?(String) && ttl.match?(/\A\d{1,12}(?:\.\d{1,9})?s\z/)
          raise APIError, "Invalid cache duration"
        end
        threats = records!(response.fetch("threats", []), "url")
        threats.each do |row|
          types = row["threatTypes"]
          unless types.is_a?(Array) && types.any? && types.all? { |type| type.is_a?(String) && !type.empty? }
            raise APIError, "Invalid threat types"
          end
        end
        match(threats.any?).merge(cache_duration: ttl.to_i)
      end

      def otx(type, value)
        category = case type
        when :hash then "file"
        when :ip then value.include?(":") ? "IPv6" : "IPv4"
        else "domain"
        end
        uri = URI("https://otx.alienvault.com/api/v1/indicators/#{category}/#{value}/general")
        response = request_json(uri, { "X-OTX-API-KEY" => @key })
        info = response["pulse_info"]
        count = info["count"] if info.is_a?(Hash)
        raise APIError, "Invalid pulse count" unless count.is_a?(Integer) && count >= 0

        { pulse_count: count }
      end

      def greynoise(value)
        response = request_json(URI("https://api.greynoise.io/v3/community/#{value}"), { "key" => @key })
        unless %w[malicious benign unknown suspicious].include?(response["classification"])
          raise APIError, "Invalid GreyNoise classification"
        end

        match(response["classification"] == "malicious").merge(classification: response["classification"])
      end

      def misp(value)
        endpoint = URI(@options.fetch(:endpoint))
        raise APIError, "Invalid MISP endpoint" if endpoint.query || endpoint.fragment || endpoint.userinfo

        result = post("#{endpoint.to_s.delete_suffix("/")}/attributes/restSearch",
          { "Authorization" => @key, "Accept" => "application/json" },
          { returnFormat: "json", value: value, to_ids: true, limit: 50 })
        data = result["response"]
        raise APIError, "Invalid MISP response" unless data.is_a?(Hash)

        rows = records!(data["Attribute"], "value")

        { attribute_count: rows.count { |row| row["value"] == value } }
      end

      def spamhaus(type, value)
        raise APIError, "Invalid DQS key" unless @key.match?(/\A[a-z0-9-]+\z/i)

        prefix = type == :domain ? "#{value}.#{@key}.dbl" : "#{IPAddr.new(value).reverse.sub(/\.(in-addr|ip6)\.arpa\z/, "")}.#{@key}.zen"
        @rate_limiter.wait_if_needed
        Resolv::DNS.open do |resolver|
          resolver.timeouts = @timeout
          records = resolver.getresources("#{prefix}.dq.spamhaus.net.", Resolv::DNS::Resource::IN::A)
          answers = records.map { |record| record.address.to_s }
          raise APIError, "Unexpected DQS response" unless answers.all? { |ip| ip.start_with?("127.0.") }

          match(answers.any?)
        end
      end
    end
  end
end
