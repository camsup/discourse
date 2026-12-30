# frozen_string_literal: true

module ApiKeyAuthorization
  def self.permitted?(env)
    env.delete(RouteMatcher::PATH_PARAMETERS)
    keys = env[Auth::DefaultCurrentUserProvider::AUTHENTICATED_KEYS_ENV] || []
    keys.all? { |key| key.allow?(env) }
  end

  def self.enforce!(env)
    CurrentUser.lookup_from_env(env)
  rescue StandardError => error
    env.delete(Auth::DefaultCurrentUserProvider::API_KEY_ENV)
    env.delete(Auth::DefaultCurrentUserProvider::USER_API_KEY_ENV)
    env.delete(Auth::DefaultCurrentUserProvider::SCOPED_API_KEY_ENV)
    env.delete(Auth::DefaultCurrentUserProvider::CURRENT_USER_KEY)
    env[Auth::DefaultCurrentUserProvider::FAILED_LOOKUP_ENV] = error
    raise
  end
end
