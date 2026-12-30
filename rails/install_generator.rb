# frozen_string_literal: true

require "rails/generators"

module ThreatIntelligence
  class InstallGenerator < Rails::Generators::Base
    namespace "threat_intelligence:install"
    source_root __dir__
    class_option :demo, type: :boolean, default: false

    def install
      template "initializer.rb.tt", "config/initializers/threat_intelligence.rb"
      mount = 'mount ThreatIntelligence::Engine => "/intel"'
      route mount unless File.read(File.join(destination_root, "config/routes.rb")).include?("mount ThreatIntelligence::Engine")
      stamp = Time.now.utc
      Dir[File.join(__dir__, "migrations/*.rb")].sort.each_with_index do |path, index|
        name = File.basename(path).sub(/\A\d+_/, "")
        next if Dir[File.join(destination_root, "db/migrate/*_#{name}")].any?

        copy_file path, "db/migrate/#{(stamp + index).strftime("%Y%m%d%H%M%S")}_#{name}"
      end
    end
  end
end
