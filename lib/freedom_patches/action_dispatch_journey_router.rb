# frozen_string_literal: true

module FreedomPatches
  module ActionDispatchJourneyRouter
    MAX_SIMULATOR_SEPARATORS = 64
    private_constant :MAX_SIMULATOR_SEPARATORS

    private

    def filter_routes(path)
      if path.bytesize > MAX_SIMULATOR_SEPARATORS && path.count("/.?") > MAX_SIMULATOR_SEPARATORS
        routes.anchored_routes.select { |route| route.path.match?(path) }
      else
        super
      end
    end
  end
end

ActionDispatch::Journey::Router.prepend(FreedomPatches::ActionDispatchJourneyRouter)
