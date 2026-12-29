# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::Provider) do
  it "registers type-specific evidence under a stable name" do
    provider = Class.new(described_class) do
      provider_name :fixture
      supports :domain, :ip

      def lookup(type, _value)
        type == :ip ? scored(42) : contextual(count: 3)
      end
    end
    registry = provider.new.register(ThreatIntelligence::Registry.new)
    expect(registry.query(:ip, "::1")).to(eq(fixture: { reputation_score: 42 }))
    expect(registry.query(:domain, "example.test")[:fixture]).to(include(status: "contextual"))
    expect(registry.query(:hash, "x")).to(be_empty)
    expect { provider.supports(:unsupported) }.to(raise_error(ArgumentError))
    expect { provider.provider_name(42) }.to(raise_error(ArgumentError))
    expect { provider.new.send(:scored, 101) }.to(raise_error(ArgumentError))
  end
end
