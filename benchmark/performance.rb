# frozen_string_literal: true

require "json"
require "open3"
require "rbconfig"

def measure_script(name, *args)
  output, status = Open3.capture2(RbConfig.ruby, File.join(__dir__, name), *args)
  abort "Benchmark failed" unless status.success?

  puts output
  output.lines.map { |line| JSON.parse(line) }
end

import = measure_script("import.rb", "100000").fetch(0)
abort "Slow SQLite import" if import.fetch("rows_per_second") < 5000
abort "Excessive peak memory" if import["peak_kib"] && import["peak_kib"] > 196_608

indexes = measure_script("networks.rb")
abort "Slow prefix lookup" if indexes.any? { |row| row.fetch("lookups_per_second") < 10_000 }
