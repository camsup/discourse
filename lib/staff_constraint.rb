# frozen_string_literal: true

class StaffConstraint
  def matches?(request)
    current_user = ApiKeyScope.authorized_user(request.env)
    current_user&.staff? && custom_staff_check(request)
  rescue Discourse::InvalidAccess, Discourse::ReadOnly
    false
  end

  # Extensibility point: plugins can overwrite this to add additional checks
  # if they require.
  def custom_staff_check(request)
    true
  end
end
