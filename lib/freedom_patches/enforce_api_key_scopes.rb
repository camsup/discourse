# frozen_string_literal: true

module EnforceApiKeyScopes
  def serve(request)
    ApiKeyAuthorization.enforce(request.env)
    super
  end
end

ActionDispatch::Routing::RouteSet::Dispatcher.prepend(EnforceApiKeyScopes)
