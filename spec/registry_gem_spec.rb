# frozen_string_literal: true

require_relative "../bin/github_packages"

RSpec.describe GitHubPackages do
  subject(:registry) { described_class.new }

  around do |example|
    Dir.mktmpdir("release") do |dir|
      @directory = dir
      example.run
    end
  end

  let(:source) do
    spec = Gem::Specification.new do |gem|
      gem.name = "threat_Intelligence"
      gem.version = "4.0.0"
      gem.authors = ["Test"]
      gem.summary = "Release fixture"
      gem.metadata["source_code_uri"] = "https://example.org"
      gem.files = ["fixture.rb"]
      gem.add_dependency("addressable", "~> 2.8")
    end
    Dir.chdir(@directory) do
      File.write("fixture.rb", "raise 'never run code from an archive'")
      File.expand_path(Gem::Package.build(spec, true))
    end
  end

  let(:sums) do
    path = File.join(@directory, "SHA256SUMS")
    File.write(path, "#{Digest::SHA256.file(source).hexdigest}  #{File.basename(source)}\n")
    path
  end

  let(:release) do
    assets = [source, sums].map do |path|
      { "name" => File.basename(path), "digest" => "sha256:#{Digest::SHA256.file(path).hexdigest}" }
    end
    { "tag" => "v4.0.0", "assets" => assets }
  end

  def payload(path)
    File.open(path, "rb") do |file|
      Gem::Package::TarReader.new(file) do |tar|
        tar.each { |entry| return entry.read if entry.full_name == "data.tar.gz" }
      end
    end
  end

  it "preserves the exact files and dependencies under the registry name" do
    original = registry.verify(release, @directory)
    archive = RegistryGem.new.build(original, @directory)
    spec = Gem::Package.new(archive).spec
    expect(spec.full_name).to(eq("threat_intelligence-4.0.0"))
    expect(spec.metadata["github_repo"]).to(eq(RegistryGem::REPO))
    expect(spec.metadata["source_code_uri"]).to(eq("https://example.org"))
    expect(spec.dependencies).to(eq(Gem::Package.new(original).spec.dependencies))
    expect(payload(archive)).to(eq(payload(source)))
    expect(payload(archive)).not_to(be_nil)
  end

  it "rejects a modified release artifact" do
    manifest = release
    File.open(source, "ab") { |file| file.write("extra") }
    expect { registry.verify(manifest, @directory) }.to(raise_error(/Release digest mismatch/))
  end

  it "checks the checksum list even when GitHub digests match" do
    File.write(sums, "empty\n")
    expect { registry.verify(release, @directory) }.to(raise_error(/Checksum mismatch/))
  end

  it "requires a single stable tag for RubyGems" do
    ["all", "v4.0.0-beta", "v4.0.0\nother"].each do |tag|
      expect { registry.stage(tag, @directory) }.to(raise_error(ArgumentError))
    end
  end

  it "refuses to stage an archive missing from GitHub Packages" do
    allow(registry).to(receive(:matching_releases).and_return([release]))
    allow(registry).to(receive(:prepare).and_return(source))
    allow(registry).to(receive(:present?).and_return(false))
    expect { registry.stage("v4.0.0", @directory) }.to(raise_error(/Publish to GitHub Packages first/))
  end
end
