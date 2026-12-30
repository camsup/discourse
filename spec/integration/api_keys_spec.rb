# frozen_string_literal: true

RSpec.describe "api keys" do
  let(:user) { Fabricate(:user) }
  let(:api_key) { ApiKey.create!(user_id: user.id, created_by_id: Discourse.system_user) }

  it "works in headers" do
    get "/session/current.json", headers: { HTTP_API_KEY: api_key.key }
    expect(response.status).to eq(200)
    expect(response.parsed_body["current_user"]["username"]).to eq(user.username)
  end

  it "does not work in parameters" do
    get "/session/current.json", params: { api_key: api_key.key }
    expect(response.status).to eq(404)
  end

  describe "source IP allowlists" do
    fab!(:restricted_key, refind: false) do
      Fabricate(:api_key, user: Fabricate(:user), allowed_ips: %w[192.0.2.1])
    end

    def get_session(peer, forwarded_for: nil)
      headers = { HTTP_API_KEY: restricted_key.key }
      headers[:HTTP_X_FORWARDED_FOR] = forwarded_for if forwarded_for
      get "/session/current.json", headers:, env: { "REMOTE_ADDR" => peer }
    end

    it "authenticates only clients on the key's allowlist" do
      get_session("203.0.113.9")
      expect(response.status).to eq(403)
      expect(response.parsed_body["error_type"]).to eq("invalid_access")

      get_session("192.0.2.1")
      expect(response.status).to eq(200)
      expect(response.parsed_body["current_user"]["id"]).to eq(restricted_key.user_id)
    end

    it "ignores X-Forwarded-For from an untrusted peer" do
      get_session("203.0.113.9", forwarded_for: "192.0.2.1")

      expect(response.status).to eq(403)
    end

    it "uses the client address forwarded by a trusted proxy" do
      get_session("10.0.0.5", forwarded_for: "198.51.100.7, 192.0.2.1")

      expect(response.status).to eq(200)
    end
  end

  it "does not allow overloaded requests to bypass granular API key scopes" do
    global_setting :reject_anonymous_min_queue_seconds, 1.0

    admin = Fabricate(:admin)
    topic = Fabricate(:topic)
    Fabricate(:post, topic: topic)
    scoped_api_key =
      Fabricate(
        :api_key,
        user: admin,
        api_key_scopes: [Fabricate.build(:api_key_scope, resource: "topics", action: "read")],
      )

    put "/t/#{topic.id}.json",
        params: {
          title: "This is an unauthorized title change",
        },
        headers: {
          HTTP_API_KEY: scoped_api_key.key,
          HTTP_X_REQUEST_START: "t=0",
        }

    expect(response.status).to eq(503)
    expect(response.body).to eq(
      "Server is currently experiencing high load. Please try again later.",
    )
    expect(topic.reload.title).not_to eq("This is an unauthorized title change")
  end

  describe "enforcing scopes on the endpoint that serves the request" do
    fab!(:admin)

    def scoped_headers(resource, action)
      scope = ApiKeyScope.new(resource:, action:)
      { HTTP_API_KEY: Fabricate(:api_key, user: admin, api_key_scopes: [scope]).key }
    end

    it "uses the overridden method of an overloaded request" do
      global_setting :reject_anonymous_min_queue_seconds, 1.0
      restricted_category = Fabricate(:private_category, group: Fabricate(:group))
      restricted_post = Fabricate(:post, topic: Fabricate(:topic, category: restricted_category))

      post "/posts.json",
           headers:
             scoped_headers("topics", "write").merge(
               HTTP_X_REQUEST_START: "t=0",
               HTTP_X_HTTP_METHOD_OVERRIDE: "GET",
             )

      expect(response.status).to eq(403)
      expect(response.body).not_to include(restricted_post.raw)
    end

    context "with a mounted app" do
      let(:mounted_app) { ->(env) { [200, {}, [CurrentUser.lookup_from_env(env).username]] } }

      after { Rails.application.reload_routes! }

      def draw(&)
        Rails.application.routes.disable_clear_and_finalize = true
        Rails.application.routes.draw(&)
      ensure
        Rails.application.routes.disable_clear_and_finalize = false
      end

      it "denies the app the user of the key" do
        app = mounted_app
        draw { get "/mounted-app" => app }

        get "/mounted-app", headers: scoped_headers("topics", "read_lists")

        expect(response.status).to eq(403)
      end
    end

    it "rejects a rate limited key even when the limit resets before the action runs" do
      freeze_time
      RateLimiter.enable
      global_setting :max_admin_api_reqs_per_minute, 1
      headers = scoped_headers("tags", "list")
      get "/tags.json", headers: headers
      reset_limit = ->(*) { freeze_time(2.minutes.from_now) }

      ActiveSupport::Notifications.subscribed(reset_limit, "start_processing.action_controller") do
        get "/latest.json", headers: headers
      end

      expect(response.status).to eq(429)
    end

    it "hides topics from the error page when no route matches" do
      SiteSetting.login_required = true
      topic = Fabricate(:post).topic

      global_setting :reject_anonymous_min_queue_seconds, 1.0

      post "/posts?user_api_key=invalid",
           headers:
             scoped_headers("topics", "write").merge(
               HTTP_X_REQUEST_START: "t=0",
               HTTP_X_HTTP_METHOD_OVERRIDE: "PUT",
             )

      expect(response.status).to eq(404)
      expect(response.body).not_to include(topic.title)
    end

    it "does not look up the user before the action when there is no key" do
      get "/srv/status"

      expect(request.env).not_to include(Auth::DefaultCurrentUserProvider::CURRENT_USER_KEY)
    end

    it "rejects message bus requests" do
      SiteSetting.login_required = true

      post "/message-bus/poll", headers: scoped_headers("topics", "read")

      expect(response.status).to eq(403)
    end
  end

  it "does not let an empty-named parameter satisfy a parameter restriction" do
    scope =
      ApiKeyScope.new(resource: "topics", action: "write", allowed_parameters: { topic_id: ["3"] })
    scoped_api_key = Fabricate(:api_key, user: Fabricate(:admin), api_key_scopes: [scope])

    post "/posts.json",
         params: {
           :title => "A topic this key may not start",
           :raw => "This topic is outside the scope of the key.",
           "" => "3",
         },
         headers: {
           HTTP_API_KEY: scoped_api_key.key,
         },
         as: :json

    expect(response.status).to eq(403)
  end

  it "allows parameters on ics routes" do
    get "/u/#{user.username}/bookmarks.ics?api_key=#{api_key.key}&api_username=#{user.username.downcase}"
    expect(response.status).to eq(200)

    # Confirm not for JSON
    get "/u/#{user.username}/bookmarks.json?api_key=#{api_key.key}&api_username=#{user.username.downcase}"
    expect(response.status).to eq(403)
  end

  it "allows parameters for handle mail" do
    admin_api_key = ApiKey.create!(user: Fabricate(:admin), created_by_id: Discourse.system_user)

    post "/admin/email/handle_mail.json?api_key=#{admin_api_key.key}", params: { email: "blah" }
    expect(response.status).to eq(200)
  end

  it "allows parameters for rss feeds" do
    SiteSetting.login_required = true

    get "/latest.rss?api_key=#{api_key.key}&api_username=#{user.username.downcase}"
    expect(response.status).to eq(200)

    # Confirm not allowed for json
    get "/latest.json?api_key=#{api_key.key}&api_username=#{user.username.downcase}"
    expect(response.status).to eq(403)
  end

  context "with a plugin registered filter" do
    before do
      plugin = Plugin::Instance.new
      plugin.add_api_parameter_route methods: [:get], actions: ["session#current"]
    end

    it "allows parameter access to the registered route" do
      get "/session/current.json", params: { api_key: api_key.key }
      expect(response.status).to eq(200)
    end
  end
end

RSpec.describe "user api keys" do
  let(:user) { Fabricate(:user) }
  let(:user_api_key) { Fabricate(:readonly_user_api_key, user: user) }

  it "rejects actions outside the scopes of the key" do
    post "/posts.json", headers: { HTTP_USER_API_KEY: user_api_key.key }

    expect(response.status).to eq(403)
    expect(response.parsed_body["error_type"]).to eq("invalid_access")
  end

  it "updates last used time on use" do
    freeze_time

    user_api_key.update_columns(last_used_at: 7.days.ago)

    get "/session/current.json", headers: { HTTP_USER_API_KEY: user_api_key.key }

    expect(user_api_key.reload.last_used_at).to eq_time(Time.zone.now)
  end

  it "allows parameters on ics routes" do
    get "/u/#{user.username}/bookmarks.ics?user_api_key=#{user_api_key.key}"
    expect(response.status).to eq(200)

    # Confirm not for JSON
    get "/u/#{user.username}/bookmarks.json?user_api_key=#{user_api_key.key}"
    expect(response.status).to eq(403)
  end

  it "allows parameters for rss feeds" do
    SiteSetting.login_required = true

    get "/latest.rss?user_api_key=#{user_api_key.key}"
    expect(response.status).to eq(200)

    # Confirm not allowed for json
    get "/latest.json?user_api_key=#{user_api_key.key}"
    expect(response.status).to eq(403)
  end

  it "can restrict scopes by parameters" do
    admin = Fabricate(:admin)

    calendar_key = Fabricate(:bookmarks_calendar_user_api_key, user: admin)

    get "/u/#{user.username}/bookmarks.json", headers: { HTTP_USER_API_KEY: calendar_key.key }
    expect(response.status).to eq(403) # Does not allow json

    get "/u/#{user.username}/bookmarks.ics", headers: { HTTP_USER_API_KEY: calendar_key.key }
    expect(response.status).to eq(200) # Allows ICS

    # Now restrict the key
    calendar_key.scopes.first.update(allowed_parameters: { username: admin.username })

    get "/u/#{user.username}/bookmarks.ics", headers: { HTTP_USER_API_KEY: calendar_key.key }
    expect(response.status).to eq(403) # Cannot access another users calendar

    get "/u/#{admin.username}/bookmarks.ics", headers: { HTTP_USER_API_KEY: calendar_key.key }
    expect(response.status).to eq(200) # Can access own calendar
  end

  context "with a plugin registered user api key scope" do
    let(:user_api_key) { Fabricate(:user_api_key) }

    before do
      metadata = Plugin::Metadata.new
      metadata.name = "My Amazing Plugin"
      plugin = Plugin::Instance.new metadata
      plugin.add_user_api_key_scope :my_magic_scope, methods: :get, actions: "session#current"
      user_api_key.scopes = [UserApiKeyScope.new(name: "my-amazing-plugin:my_magic_scope")]
      user_api_key.save!
    end

    it "allows parameter access to the registered route" do
      get "/session/current.json", headers: { HTTP_USER_API_KEY: user_api_key.key }
      expect(response.status).to eq(200)
    end
  end
end
