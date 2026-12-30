# frozen_string_literal: true

require "bundler"
require "json"

specs = Bundler.load.specs.to_h { |spec| [spec.name, spec] }
root = specs.fetch("threat_Intelligence")
queue = [root.name]
components = {}
edges = {}
until queue.empty?
  name = queue.shift
  next if components.key?(name)

  spec = specs.fetch(name)
  ref = "pkg:gem/#{name}@#{spec.version}"
  components[name] = { type: "library", name: name, version: spec.version.to_s,
                       "bom-ref" => ref, purl: ref }
  edges[name] = spec.runtime_dependencies.map(&:name).sort
  queue.concat(edges.fetch(name))
end

dependencies = edges.map do |name, children|
  { ref: components.fetch(name).fetch(:purl), dependsOn: children.map { |child| components.fetch(child).fetch(:purl) } }
end
puts JSON.pretty_generate(bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
  metadata: { component: components.delete(root.name) }, components: components.values, dependencies: dependencies)
