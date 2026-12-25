# frozen_string_literal: true

require_relative "lib/threat_intelligence/version"

Gem::Specification.new do |spec|
  spec.name = "threat_Intelligence"
  spec.version = ThreatIntelligence::VERSION
  spec.authors = ["aleksandar-popovic"]
  spec.email = ["aleksandar.popovic@hotmail.com"]

  spec.summary = "Check domain, IP and URL reputation with VirusTotal and AbuseIPDB."
  spec.homepage = "https://github.com/alekpopovic/threat_Intelligence"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"

  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(["git", "ls-files", "-z"], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?("benchmark/", "Steepfile", ".tool-versions", ".ruby-version", ".vscode/", "bin/", "Gemfile", ".gitignore", ".rspec", "spec/", ".github/", ".rubocop.yml")
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib", "compat"]
  spec.add_dependency("addressable", "~> 2.8")
  spec.add_dependency("connection_pool", ">= 2.5", "< 4")
  spec.add_dependency("csv", "~> 3.3")
  spec.add_dependency("erb", ">= 4", "< 8")
  spec.add_dependency("public_suffix", ">= 5", "< 9")
  spec.add_dependency("base64", ">= 0.1", "< 1")
  spec.add_dependency("logger", "~> 1.5")
  spec.add_dependency("concurrent-ruby", "~> 1.2")
  spec.add_dependency("redis", "~> 5.0")
end
