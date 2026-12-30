# frozen_string_literal: true

require_relative "lib/threat_intelligence/version"

Gem::Specification.new do |spec|
  spec.name = "threat_Intelligence"
  spec.version = ThreatIntelligence::VERSION
  spec.authors = ["aleksandar-popovic"]
  spec.email = ["aleksandar.popovic@hotmail.com"]

  spec.summary = "Analyze IP, domain, URL and file reputation with optional intelligence providers."
  spec.homepage = "https://github.com/alekpopovic/threat_Intelligence"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"

  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"

  spec.files = Dir.chdir(__dir__) do
    Dir["rails/**/*.rb", "rails/*.tt", "app/**/*.rb", "app/**/*.erb", "config/routes.rb", "dashboard/*.css", "dashboard/*.js",
      "lib/threat_intelligence/report-v1.json", "lib/**/*.rb", "lib/tasks/*.rake", "compat/**/*.rb", "sig/**/*.rbs", "exe/*", "examples/*.rb", "examples/*.ru", "examples/*.json",
      "ARCHITECTURE.md", "BENCHMARKS.md", "CONTRIBUTING.md", "ROADMAP.md",
      "README.md", "README.sr.md", "LICENSE.txt", "SECURITY.md", "CHANGELOG.md", "CODE_OF_CONDUCT.md"].sort
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib", "compat"]
  spec.add_dependency("addressable", "~> 2.8")
  spec.add_dependency("base64", ">= 0.1", "< 1")
  spec.add_dependency("concurrent-ruby", "~> 1.2")
  spec.add_dependency("connection_pool", ">= 2.5", "< 4")
  spec.add_dependency("csv", "~> 3.3")
  spec.add_dependency("erb", ">= 4", "< 8")
  spec.add_dependency("logger", "~> 1.5")
  spec.add_dependency("public_suffix", ">= 5", "< 9")
  spec.add_dependency("redis", "~> 5.0")
end
