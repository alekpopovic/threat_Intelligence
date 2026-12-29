# frozen_string_literal: true

require_relative "../benchmark/classifier"

RSpec.describe(ClassifierBenchmark) do
  it "guards each cohort against regressions without requiring current mistakes" do
    metrics = described_class.run
    { "international" => [0, 0], "brand" => [0, 2], "search" => [2, 0], "address" => [0, 0] }.each do |group, (fp, fn)|
      values = metrics.fetch(group)
      expect(values.values_at(:tp, :fp, :tn, :fn).sum).to(eq(12))
      expect(values[:fp]).to(be <= fp)
      expect(values[:fn]).to(be <= fn)
    end
    expect(metrics.fetch("search")[:recall]).to(be_nil)
    expect(metrics.fetch("total")[:f1]).to(be >= 0.8889)
  end
end
