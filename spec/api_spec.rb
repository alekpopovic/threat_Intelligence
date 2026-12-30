# frozen_string_literal: true

RSpec.describe(ThreatIntelligence::API) do
  let(:token) { "x" * 40 }
  let(:app) { described_class.new(token: token) }

  after { app.close }

  def request(action, data = nil)
    env = { "HTTP_AUTHORIZATION" => "Bearer #{token}", "REQUEST_METHOD" => data ? "POST" : "GET",
            "PATH_INFO" => "/api/v1/#{action}", "rack.input" => StringIO.new(data.to_json), "CONTENT_TYPE" => "application/json" }
    app.call(env)
  end

  it "authenticates health, inventory and metrics and never shares submitted paths" do
    expect { described_class.new(token: "short") }.to raise_error(ArgumentError)
    expect(app.inspect).not_to include(token)
    expect(app.call({}).first).to eq(401)
    expect(request("health").last.join).to include('"offline":true')
    %w[version providers metrics].each { |path| expect(request(path).first).to eq(200) }
    expect(request("unknown").first).to eq(404)
    response = request("analyze", target: "https://example.org/SECRET?q=SECRET")
    expect(response.first).to eq(200)
    expect(response.last.join).not_to include("SECRET")
    expect(JSON.parse(request("bulk", targets: ["::1", "bad"]).last.join).size).to eq(2)
    expect(request("bulk", targets: ["a"] * 101).first).to eq(400)
    expect(request("bulk", targets: ["a" * 70_000]).first).to eq(413)
    expect(request("analyze", []).first).to eq(400)
  end

  it "rejects traffic above the process limit" do
    60.times { request("health") }
    expect(request("health").first).to eq(429)
  end
end
