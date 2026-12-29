# frozen_string_literal: true

module ThreatIntelligence
  class Privacy
    attr_accessor :share_query, :share_path, :redact_paths

    def initialize
      @share_query = false
      @share_path = true
      @redact_paths = false
    end

    def permits_url?(uri, options = {})
      return false if uri.query && (!share_query || options[:share_query] == false)
      return false if uri.path != "/" && (!share_path || options[:share_path] == false)

      true
    end

    def display_url(uri)
      Target.redact(uri, hide_path: redact_paths)
    end
  end
end
