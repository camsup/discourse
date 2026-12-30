# frozen_string_literal: true

class AdminConstraint
  def initialize(options = {})
    @require_master = options[:require_master]
    @reject_api_keys = options[:reject_api_keys]
  end

  def matches?(request)
    return false if @require_master && RailsMultisite::ConnectionManagement.current_db != "default"
    current_user = CurrentUser.lookup_from_env(request.env)
    return false if @reject_api_keys && api_key?(request.env)
    current_user&.admin? && custom_admin_check(request)
  rescue Discourse::InvalidAccess, Discourse::ReadOnly
    false
  end

  def api_key?(env)
    provider = Auth::DefaultCurrentUserProvider
    env.values_at(provider::API_KEY_ENV, provider::USER_API_KEY_ENV).any?
  end

  # Extensibility point: plugins can overwrite this to add additional checks
  # if they require.
  def custom_admin_check(request)
    true
  end
end
