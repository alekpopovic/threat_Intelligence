# frozen_string_literal: true

require "digest/sha2"
require "fileutils"
require "rbconfig"
require_relative "../lib/threat_intelligence/version"

FileUtils.mkdir_p("pkg")
name = "threat_Intelligence-#{ThreatIntelligence::VERSION}.gem"
abort "Build failed" unless system(RbConfig.ruby, "-S", "gem", "build", "threat_Intelligence.gemspec", "--output", "pkg/#{name}")
abort "SBOM failed" unless system(RbConfig.ruby, "bin/sbom.rb", out: "pkg/sbom.cdx.json")

Dir.chdir("pkg") do
  File.open("SHA256SUMS", "w") do |output|
    [name, "sbom.cdx.json"].each { |file| output.puts("#{Digest::SHA256.file(file).hexdigest}  #{file}") }
  end
end
