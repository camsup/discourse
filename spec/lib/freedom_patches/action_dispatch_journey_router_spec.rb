# frozen_string_literal: true

RSpec.describe FreedomPatches::ActionDispatchJourneyRouter, type: :request do
  it "recognizes deep secure upload paths with exact path capture" do
    store_path =
      "#{Array.new(70) { "folder" }.join("/")}/original/2X/f/f62055931bb702c7fd8f552fb901f977e0289a18.png"

    expect(Rails.application.routes.recognize_path("/secure-uploads/#{store_path}")).to eq(
      controller: "uploads",
      action: "show_secure",
      path: store_path,
    )
  end

  it "recognizes deep category paths with exact slug and id capture" do
    category_path = "#{"a/" * 70}123"

    expect(Rails.application.routes.recognize_path("/c/#{category_path}")).to eq(
      controller: "list",
      action: "category_default",
      category_slug_path_with_id: category_path,
    )
  end

  it "recognizes dotted user paths with exact username capture" do
    username = "#{"a." * 70}a"

    expect(Rails.application.routes.recognize_path("/u/#{username}")).to eq(
      controller: "users",
      action: "show",
      username:,
    )
  end

  it "raises routing error for dense unmatched paths" do
    expect { Rails.application.routes.recognize_path("/t/#{"1/" * 100}") }.to raise_error(
      ActionController::RoutingError,
    )
  end

  it "serves dense HTTP request paths without stalling" do
    get "/c/#{"a/" * 100}"

    expect(response.status).to eq(404)
  end

  it "matches anchored routes identically to Journey's simulator" do
    routes = Rails.application.routes.routes
    simulator = routes.simulator

    %w[
      /t/123
      /t/slug/123/4.md
      /u/alice/bookmarks.json
      /c/bug/1.md
      /secure-uploads/original/1X/a.png
      /uploads/default/original/1X/a.png
    ].each do |path|
      simulator_routes = simulator.memos(path) { [] }.map(&:precedence).sort
      matched_routes =
        routes.anchored_routes.select { |route| route.path.match?(path) }.map(&:precedence).sort

      expect(matched_routes).to eq(simulator_routes), "Mismatch for #{path}"
    end
  end
end
