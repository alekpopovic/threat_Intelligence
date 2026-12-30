# frozen_string_literal: true

require "digest/sha2"
require "fileutils"
require "json"
require "open3"
require "rubygems/package"
require "tmpdir"
require_relative "registry_gem"

# Publish only verified release payloads. Never execute historical code.
class GitHubPackages
  REPO = "alekpopovic/threat_Intelligence"
  NAME = "threat_Intelligence"
  HOST = "https://rubygems.pkg.github.com/alekpopovic"
  TAG = /\Av(\d+\.\d+\.\d+)\z/

  def publish(selection)
    releases = matching_releases(selection)
    releases.each do |release|
      Dir.mktmpdir("ti-publish") { |dir| mirror(release, dir) }
    end
    puts "Verified #{releases.size} release(s) in GitHub Packages"
  end

  # Stage exactly one previously published and verified registry archive.
  def stage(tag, directory)
    raise ArgumentError unless TAG.match?(tag)

    release = matching_releases(tag).fetch(0)
    Dir.mktmpdir("ti-verify") do |tmp|
      path = prepare(release, tmp)
      raise "Publish to GitHub Packages first" unless present?(path)

      FileUtils.cp(path, directory)
      File.join(directory, File.basename(path))
    end
  end

  def verify(release, dir)
    version = TAG.match(release.fetch("tag"))[1]
    name = "#{NAME}-#{version}.gem"
    gem = File.join(dir, name)
    sums = File.join(dir, "SHA256SUMS")
    [gem, sums].each do |path|
      asset = release.fetch("assets").find { |entry| entry.fetch("name") == File.basename(path) }
      raise "Release digest mismatch for #{File.basename(path)}" unless asset && asset["digest"] == "sha256:#{Digest::SHA256.file(path).hexdigest}"
    end
    digest = Digest::SHA256.file(gem).hexdigest
    raise "Checksum mismatch for #{name}" unless File.readlines(sums, chomp: true).include?("#{digest}  #{name}")

    package = Gem::Package.new(gem)
    package.verify
    raise "Unexpected gem identity" unless package.spec.full_name == "#{NAME}-#{version}"

    gem
  end

  private

  def matching_releases(selection)
    raise ArgumentError unless selection == "all" || TAG.match?(selection)

    query = ".[] | select(.draft == false and .prerelease == false) | {tag: .tag_name, assets: [.assets[] | {name,digest}]} | @json"
    data = command("gh", "api", "--paginate", "repos/#{REPO}/releases?per_page=100", "--jq", query)
    releases = data.lines.map { |line| JSON.parse(line) }
    releases.select! { |row| TAG.match?(row["tag"]) && (selection == "all" || row["tag"] == selection) }
    raise "No matching published release" if releases.empty?

    releases.sort_by { |row| Gem::Version.new(row["tag"].delete_prefix("v")) }
  end

  def command(*args, input: "")
    output, status = Open3.capture2(*args, stdin_data: input)
    raise "#{args.first} failed (#{status.exitstatus})" unless status.success?

    output
  end

  def prepare(release, dir)
    tag = release.fetch("tag")
    name = "#{NAME}-#{tag.delete_prefix("v")}.gem"
    command("gh", "release", "download", tag, "--repo", REPO, "--dir", dir, "--pattern", name, "--pattern", "SHA256SUMS")
    gem = RegistryGem.new.build(verify(release, dir), dir)
    puts "#{Digest::SHA256.file(gem).hexdigest}  #{File.basename(gem)}"
    gem
  end

  def mirror(release, dir)
    tag = release.fetch("tag")
    gem = prepare(release, dir)
    if present?(gem)
      puts "#{tag} already published and identical"
      return
    end

    puts "Publishing #{tag} to #{HOST}"
    ok = system({ "GEM_HOST_API_KEY" => "Bearer #{ENV.fetch("GH_TOKEN")}" }, "gem", "push", "--host", HOST, gem)
    raise "Push failed for #{tag}" unless ok

    6.times do |attempt|
      sleep(2**(attempt - 1)) if attempt.positive?
      if present?(gem)
        puts "#{tag} downloaded and verified"
        return
      end
    end
    raise "Unable to verify #{tag} after publishing"
  end

  def present?(gem)
    path = "#{gem}.download"
    auth = %(user = "#{ENV.fetch("GITHUB_ACTOR")}:#{ENV.fetch("GH_TOKEN")}"\n)
    code = command("curl", "--silent", "--show-error", "--location", "--proto", "=https", "--retry", "3",
      "--max-time", "60", "--output", path, "--write-out", "%{http_code}", "--config", "-",
      "#{HOST}/gems/#{File.basename(gem)}", input: auth)
    return false if code == "404"
    raise "Package download returned HTTP #{code}" unless code == "200"
    raise "Existing registry package differs from #{File.basename(gem)}" unless Digest::SHA256.file(path) == Digest::SHA256.file(gem)

    true
  end
end

if $PROGRAM_NAME == __FILE__
  abort "Run on the upstream repository in GitHub Actions" unless ENV["GITHUB_ACTIONS"] == "true" && ENV["GITHUB_REPOSITORY"] == GitHubPackages::REPO
  $stdout.sync = true
  GitHubPackages.new.publish(ENV.fetch("RELEASE_TAG"))
end
