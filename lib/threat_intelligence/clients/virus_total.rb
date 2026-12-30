# frozen_string_literal: true

module ThreatIntelligence
  module Clients
    # Read existing reports from VirusTotal.
    class VirusTotal < BaseAPI
      # VirusTotal API endpoint.
      BASE_URL = "https://www.virustotal.com/api/v3"

      # Retrieve a domain report.
      def analyze_domain(domain)
        return { error: "Provider disabled or missing key", status: "disabled" } unless api_key_configured?

        fetch_with_cache("vt:domain:#{domain}") do
          uri = URI("#{BASE_URL}/domains/#{domain}")
          headers = { "x-apikey" => @config.virustotal_api_key }

          result = make_request(uri, headers)
          parse_domain_response(result)
        end
      end

      # Retrieve an IP report.
      def analyze_ip(ip)
        return { error: "Provider disabled or missing key", status: "disabled" } unless api_key_configured?

        fetch_with_cache("vt:ip:#{ip}") do
          uri = URI("#{BASE_URL}/ip_addresses/#{ip}")
          headers = { "x-apikey" => @config.virustotal_api_key }

          result = make_request(uri, headers)
          parse_ip_response(result)
        end
      end

      # Look up an existing URL report by its encoded identifier.
      def analyze_url(url)
        return { error: "Provider disabled or missing key", status: "disabled" } unless api_key_configured?

        url_id = Base64.urlsafe_encode64(url).tr("=", "")
        fetch_with_cache("vt:url:#{Digest::SHA256.hexdigest(url)}") do
          uri = URI("#{BASE_URL}/urls/#{url_id}")
          headers = { "x-apikey" => @config.virustotal_api_key }

          result = make_request(uri, headers)
          attributes = result["data"]["attributes"]
          if attributes.is_a?(Hash) && attributes.key?("url") && attributes["url"] != url
            raise InvalidResponseError, "Unrelated URL"
          end

          parse_url_response(result)
        end
      end

      # Request file evidence by digest or network context by ASN.
      def indicator(type, value)
        return { error: "Provider disabled or missing key", status: "disabled" } unless api_key_configured?

        path = { hash: "files", asn: "autonomous_systems" }.fetch(type)
        fetch_with_cache("vt:#{type}:#{value}") do
          uri = URI("#{BASE_URL}/#{path}/#{value}")
          response = make_request(uri, { "x-apikey" => @config.virustotal_api_key })
          parse_response(response, :last_analysis_date, :country, :as_owner, context: type == :asn)
        end
      end

      private

      def api_key_configured?
        @config.enabled?(:virustotal)
      end

      def parse_domain_response(response)
        parse_response(response, :categories, :creation_date, :last_analysis_date)
      end

      def parse_ip_response(response)
        parse_response(response, :country, :asn, :network, :last_analysis_date)
      end

      def parse_url_response(response)
        parse_response(response, :categories, :last_analysis_date)
      end

      def parse_response(response, *fields, context: false)
        data = response.dig("data", "attributes")
        raise InvalidResponseError, "Invalid VirusTotal attributes" unless data.is_a?(Hash)

        timestamp = data["last_analysis_date"]
        raise InvalidResponseError, "Invalid analysis date" unless timestamp.nil? || (timestamp.is_a?(Integer) && (0..Time.now.to_i).cover?(timestamp))

        stats = data.fetch("last_analysis_stats", context ? Hash.new : nil)
        unless stats.is_a?(Hash) && stats.values.all? { |n| n.is_a?(Integer) && (0..2_147_483_647).cover?(n) }
          raise InvalidResponseError, "Invalid VirusTotal counts"
        end

        # @type var result: data
        result = {
          reputation_score: calculate_reputation_score(stats),
          malicious: stats.fetch("malicious", 0),
          suspicious: stats.fetch("suspicious", 0),
          harmless: stats.fetch("harmless", 0),
        }
        fields.each do |key|
          field = data[key.to_s]
          expected = { categories: Hash, asn: Integer, creation_date: Integer, last_analysis_date: Integer }.fetch(key, String)
          raise InvalidResponseError, "Invalid VirusTotal field" unless field.nil? || field.is_a?(expected)

          result[key] = field
        end
        result[:status] = "contextual" if context && stats.empty?
        result
      end

      def calculate_reputation_score(stats)
        malicious = stats.fetch("malicious", 0)
        suspicious = stats.fetch("suspicious", 0)
        total = malicious + suspicious + stats.fetch("harmless", 0)
        return if total.zero?

        (100 - (malicious + suspicious * 0.5) / total * 100).round(2)
      end
    end
  end
end
