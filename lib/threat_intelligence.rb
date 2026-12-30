# frozen_string_literal: true

require "addressable/uri"
require "public_suffix"
require "base64"
require "csv"
require "erb"
require "yaml"
require "optparse"
require "concurrent"
require "connection_pool"
require "digest/sha2"
require "ipaddr"
require "json"
require "logger"
require "net/http"
require "redis"
require "resolv"
require "securerandom"
require "set"
require "time"
require "uri"

require_relative "threat_intelligence/version"
require_relative "threat_intelligence/privacy"
require_relative "threat_intelligence/calibration"
require_relative "threat_intelligence/config"
require_relative "threat_intelligence/deadline"
require_relative "threat_intelligence/metrics"
require_relative "threat_intelligence/cache"
require_relative "threat_intelligence/rate_limiter"
require_relative "threat_intelligence/clients/base_api"
require_relative "threat_intelligence/clients/feed"
require_relative "threat_intelligence/clients/virus_total"
require_relative "threat_intelligence/clients/abuse_ipdb"
require_relative "threat_intelligence/target"
require_relative "threat_intelligence/network_index"
require_relative "threat_intelligence/json_array"
require_relative "threat_intelligence/feed_reader"
require_relative "threat_intelligence/stix"
require_relative "threat_intelligence/taxii"
require_relative "threat_intelligence/local_feed"
require_relative "threat_intelligence/feed_manager"
require_relative "threat_intelligence/sqlite_feed"
require_relative "threat_intelligence/host_list"
require_relative "threat_intelligence/reputation"
require_relative "threat_intelligence/evidence"
require_relative "threat_intelligence/scoring_engine"
require_relative "threat_intelligence/decision"
require_relative "threat_intelligence/rules"
require_relative "threat_intelligence/result"
require_relative "threat_intelligence/signal_model"
require_relative "threat_intelligence/model_registry"
require_relative "threat_intelligence/url_classifier"
require_relative "threat_intelligence/checkers/domain_reputation"
require_relative "threat_intelligence/checkers/ip_reputation"
require_relative "threat_intelligence/provider"
require_relative "threat_intelligence/registry"
require_relative "threat_intelligence/audit_log"
require_relative "threat_intelligence/history"
require_relative "threat_intelligence/bulk_processor"
require_relative "threat_intelligence/cli_output"
require_relative "threat_intelligence/stix_report"
require_relative "threat_intelligence/service"
require_relative "threat_intelligence/html_report"
require_relative "threat_intelligence/event_export"
require_relative "threat_intelligence/integrations"
require_relative "threat_intelligence/activity"
require_relative "threat_intelligence/api"
require_relative "threat_intelligence/delivery"
require_relative "threat_intelligence/report_generator"
require_relative "threat_intelligence/report_comparison"
require_relative "threat_intelligence/correlation"
require_relative "threat_intelligence/resume"
require_relative "threat_intelligence/provider_health"
require_relative "threat_intelligence/cli_settings"
require_relative "threat_intelligence/cli"

# Local heuristics, optional reputation providers and reporting for defensive indicator analysis.
module ThreatIntelligence
  autoload :PostgresFeed, "threat_intelligence/postgres_feed"

  # Base exception for gem errors.
  class Error < StandardError; end
  class << self
    # Analyze one indicator with a fresh service. Use {with_service} for repeated lookups.
    # @param target [String] IP, domain, sender, HTTP(S) URL, file hash or ASN
    # @return [Result] execution status, evidence and verdict
    def analyze(target, **options)
      with_service(**options) { |service| service.analyze(target) }
    end

    # Stream results in input order and close the service when the block exits.
    # @yieldparam result [Result] one result per input
    def each_result(targets, max_concurrency: 5, **options)
      return enum_for(:each_result, targets, max_concurrency: max_concurrency, **options) unless block_given?

      with_service(**options) do |service|
        service.each_result(targets, max_concurrency: max_concurrency) { |row| yield row }
      end
      nil
    end

    # Open a shared service for the duration of the block. Always closes it on exit.
    # @yieldparam service [Service] reusable analysis context
    def with_service(**options)
      service = Service.new(**options)
      yield service
    ensure
      service&.close
    end
  end
end
