# frozen_string_literal: true

require "digest/sha2"
require "rubygems/package"
require "stringio"
require "yaml"
require "zlib"

# Both registries use a lowercase gem identity. Keep data.tar.gz verbatim.
class RegistryGem
  NAME = "threat_intelligence"
  REPO = "ssh://github.com/alekpopovic/threat_Intelligence"

  def build(source, directory)
    original = Gem::Package.new(source)
    original.verify
    raise "Unexpected source name" unless original.spec.name == "threat_Intelligence"

    entries = read(source)
    metadata = Zlib.gunzip(entries.fetch("metadata.gz"))
    raise "Invalid release metadata" unless metadata.sub!(/^name: threat_Intelligence$/, "name: #{NAME}")
    raise "Unexpected repository field" if metadata.match?(/^  github_repo:/)
    raise "Missing metadata" unless metadata.sub!(/^metadata:$/, "metadata:\n  github_repo: #{REPO}")

    entries["metadata.gz"] = gzip(metadata)
    sums = [Digest::SHA256, Digest::SHA512].to_h do |algorithm|
      [algorithm.name.split("::").last, entries.transform_values { |body| algorithm.hexdigest(body) }]
    end
    entries["checksums.yaml.gz"] = gzip(YAML.dump(sums))
    path = File.join(directory, "#{NAME}-#{original.spec.version}.gem")
    File.open(path, "wb") do |file|
      Gem::Package::TarWriter.new(file) do |tar|
        entries.each do |name, content|
          tar.add_file_simple(name, 0o644, content.bytesize) { |io| io.write(content) }
        end
      end
    end
    package = Gem::Package.new(path)
    package.verify
    raise "Incorrect registry name" unless package.spec.full_name == File.basename(path, ".gem")
    raise "Incorrect repository" unless package.spec.metadata["github_repo"] == REPO
    raise "Payload changed" unless read(path).fetch("data.tar.gz") == entries.fetch("data.tar.gz")

    path
  end

  private

  def read(path)
    entries = {}
    File.open(path, "rb") do |file|
      Gem::Package::TarReader.new(file) do |tar|
        tar.each do |entry|
          name = entry.full_name
          raise "Unexpected gem entry" unless %w[metadata.gz data.tar.gz checksums.yaml.gz].include?(name) && !entries.key?(name)

          entries[name] = entry.read
        end
      end
    end
    entries.delete("checksums.yaml.gz")
    entries
  end

  def gzip(data)
    io = StringIO.new("".b)
    writer = Zlib::GzipWriter.new(io, Zlib::NO_COMPRESSION)
    writer.mtime = 0
    writer.write(data)
    writer.finish
    io.string
  end
end
