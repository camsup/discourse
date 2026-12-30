# frozen_string_literal: true

module ApiKeyAuthorization
  def self.permitted?(env)
    env.delete(RouteMatcher::PATH_PARAMETERS)
    keys = env[Auth::DefaultCurrentUserProvider::AUTHENTICATED_KEYS_ENV] || []
    keys.all? { |key| key.allow?(env) }
  end

  def self.enforce(env)
    return if !key_presented?(env)

    begin
      Discourse.current_user_provider.new(env).current_user
    rescue StandardError
      return
    end
    return if permitted?(env)

    env.delete(Auth::DefaultCurrentUserProvider::API_KEY_ENV)
    env.delete(Auth::DefaultCurrentUserProvider::USER_API_KEY_ENV)
    env.delete(Auth::DefaultCurrentUserProvider::SCOPED_API_KEY_ENV)
    env.delete(Auth::DefaultCurrentUserProvider::CURRENT_USER_KEY)
    env[Auth::DefaultCurrentUserProvider::FAILED_LOOKUP_ENV] = Discourse::InvalidAccess.new
  end

  def self.key_presented?(env)
    request = Rack::Request.new(env)
    env[Auth::DefaultCurrentUserProvider::AUTHENTICATED_KEYS_ENV].present? ||
      env[Auth::DefaultCurrentUserProvider::HEADER_API_KEY].present? ||
      env[Auth::DefaultCurrentUserProvider::USER_API_KEY].present? ||
      request[Auth::DefaultCurrentUserProvider::API_KEY].present? ||
      request[Auth::DefaultCurrentUserProvider::PARAMETER_USER_API_KEY].present?
  rescue StandardError
    false
  end
  private_class_method :key_presented?
end
