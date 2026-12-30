local http = require("socket.http")
local ltn12 = require("ltn12")
local mime = require("mime")
local test_support = require("test_support")
require 'busted.runner'()

-- the revocation store key of a cookie's session id, the 32 bytes after the
-- 3 byte type and flags of the cookie header
local function session_id_key(cookie)
  local value = cookie:match("^[^=]+=([^;]+)")
  local header = value:sub(1, 48):gsub("-", "+"):gsub("_", "/")
  local sid = mime.unb64(header):sub(4, 35)
  return (mime.b64(sid):gsub("%+", "-"):gsub("/", "_"):gsub("=", ""))
end

local function revocation_has(key)
  local body = http.request("http://127.0.0.1/revocation-has?key=" .. key)
  return body:match("yes") ~= nil
end

describe("when session startup returns no session", function()
  test_support.start_server({
    session_start_fails = true,
  })
  teardown(test_support.stop_server)

  local response_body = {}
  local _, status = http.request({
    url = "http://127.0.0.1/default/t",
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })

  it("returns the startup error without authenticating the request", function()
    assert.are.equals(401, status)
    assert.truthy(string.find(table.concat(response_body), "session start failed", 1, true))
  end)
end)

describe("when revocation_fail_mode is closed and the revocation store read fails", function()
  test_support.start_server({
    revocation_test = {
      fail_mode = "closed",
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  test_support.fail_revocation_reads()

  local response_body = {}
  local _, status = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })
  local body = table.concat(response_body)

  it("propagates the session start failure", function()
    assert.are.equals(401, status)
    assert.truthy(string.find(body, "unable to check session revocation", 1, true))
  end)

  it("does not authenticate the request", function()
    assert.is_nil(string.find(body, "hello, world!", 1, true))
  end)
end)

describe("when revocation_fail_mode is open and the revocation store read fails", function()
  test_support.start_server({
    revocation_test = {
      fail_mode = "open",
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  test_support.fail_revocation_reads()

  local response_body = {}
  local _, status = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })

  it("authenticates the request", function()
    assert.are.equals(200, status)
    assert.truthy(string.find(table.concat(response_body), "hello, world!", 1, true))
  end)
end)

-- lua-resty-session 4.5.1 returns a failed revocation write in either fail mode
for _, fail_mode in ipairs({ "closed", "open" }) do
  describe("when revocation_fail_mode is " .. fail_mode .. " and the revocation store is unreachable during logout", function()
    test_support.start_server({
      revocation_test = {
        fail_mode = fail_mode,
        set_fails = true,
      },
    })
    teardown(test_support.stop_server)

    local _, _, cookie = test_support.login()

    local response_body = {}
    local _, status = http.request({
      url = "http://127.0.0.1/default/logout",
      headers = { cookie = cookie },
      redirect = false,
      sink = ltn12.sink.table(response_body),
    })
    local body = table.concat(response_body)

    it("propagates destroy failure", function()
      assert.are.equals(401, status)
      assert.truthy(string.find(body, "unable to mark session revoked", 1, true))
    end)

    it("leaves the session valid for replay", function()
      local _, replay_status = http.request({
        url = "http://127.0.0.1/default/t",
        headers = { cookie = cookie },
        redirect = false,
      })
      assert.are.equals(200, replay_status)
    end)
  end)
end

describe("when the session cannot be revoked during logout and revoke_tokens_on_logout is set", function()
  test_support.start_server({
    oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = {
        revocation_endpoint = "http://127.0.0.1/revocation",
      },
    },
    revocation_test = {
      fail_mode = "closed",
      set_fails = true,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()

  local response_body = {}
  local _, status = http.request({
    url = "http://127.0.0.1/default/logout",
    headers = { cookie = cookie },
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })

  it("still revokes the tokens", function()
    assert.error_log_contains("revocation of refresh_token successful")
    assert.error_log_contains("revocation of access_token successful")
  end)
end)

describe("when a logout opens a session that is due for a rolling refresh", function()
  test_support.start_server({
    revocation_test = {
      fail_mode = "closed",
      rolling_timeout = 20,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()

  -- past 75% of the rolling timeout, where start() would save the session
  -- under a new session id
  os.execute("sleep 16")

  local _, logout_status = http.request({
    url = "http://127.0.0.1/default/logout",
    headers = { cookie = cookie },
    redirect = false,
  })

  it("logout completes", function()
    assert.are.equals(200, logout_status)
  end)

  it("revokes the session id of the cookie presented at logout", function()
    local _, replay_status = http.request({
      url = "http://127.0.0.1/default/t",
      headers = { cookie = cookie },
      redirect = false,
    })
    assert.are.equals(302, replay_status)
  end)

  -- check that the presented session id was marked: after a refresh it would be
  -- the new one
  it("did not refresh the session before revoking it", function()
    assert.is_true(revocation_has(session_id_key(cookie)))
  end)
end)

describe("when a logout presents a session that another request has already saved", function()
  test_support.start_server({
    token_response_expires_in = 0,
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  os.execute("sleep 1.5")

  -- refreshing the expired token saves the session, which exchanges the cookie
  local _, refresh_status, refresh_headers = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
  })
  local saved_cookie = refresh_headers["set-cookie"]

  local _, logout_status = http.request({
    url = "http://127.0.0.1/default/logout",
    headers = { cookie = cookie },
    redirect = false,
  })

  it("the other request saved the session", function()
    assert.are.equals(200, refresh_status)
    assert.is_not_nil(saved_cookie)
  end)

  it("logout completes", function()
    assert.are.equals(200, logout_status)
  end)

  it("revokes the session the presented cookie was exchanged for", function()
    local _, replay_status = http.request({
      url = "http://127.0.0.1/default/t",
      headers = { cookie = saved_cookie:match("^[^;]+") },
      redirect = false,
    })
    assert.are.equals(302, replay_status)
  end)
end)

describe("when revocation_fail_mode is closed and the revocation store cannot claim the exchange of a session", function()
  test_support.start_server({
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
      rolling_timeout = 20,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  test_support.fail_revocation_adds()

  -- past 75% of the rolling timeout, where opening the session refreshes it
  os.execute("sleep 16")

  local response_body = {}
  local _, status = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })
  local body = table.concat(response_body)

  it("propagates the session start failure", function()
    assert.are.equals(401, status)
    assert.truthy(string.find(body, "unable to claim session exchange", 1, true))
  end)

  it("does not authenticate the request", function()
    assert.is_nil(string.find(body, "hello, world!", 1, true))
  end)
end)

describe("when a cookie that was exchanged is presented again after stale_ttl", function()
  test_support.start_server({
    token_response_expires_in = 0,
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
      stale_ttl = 2,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  os.execute("sleep 1.5")

  -- refreshing the expired token saves the session, which exchanges the cookie
  local _, refresh_status = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
  })

  os.execute("sleep 3")

  local _, replay_status = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
  })

  it("the first request exchanged the session", function()
    assert.are.equals(200, refresh_status)
  end)

  it("does not authenticate the replay", function()
    assert.are_not.equals(200, replay_status)
  end)

  it("logs that an exchanged session was used again", function()
    assert.error_log_contains("an exchanged session was used again")
  end)
end)

describe("when a logout presents a stale cookie and revoke_tokens_on_logout is set", function()
  test_support.start_server({
    token_response_expires_in = 0,
    token_rotation = true,
    oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = {
        revocation_endpoint = "http://127.0.0.1/revocation",
      },
    },
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  os.execute("sleep 1.5")

  -- a request refreshes the tokens (r0 and a0 become r1 and a1) and saves the session
  local _, refresh_status, refresh_headers = http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = cookie },
    redirect = false,
  })
  os.execute("sleep 1.5")
  -- and another one refreshes them again with the saved session (r2 and a2)
  http.request({
    url = "http://127.0.0.1/default/t",
    headers = { cookie = refresh_headers["set-cookie"]:match("^[^;]+") },
    redirect = false,
  })

  -- the logout still carries the first cookie
  local _, logout_status = http.request({
    url = "http://127.0.0.1/default/logout",
    headers = { cookie = cookie },
    redirect = false,
  })

  it("the other requests refreshed the tokens", function()
    assert.are.equals(200, refresh_status)
    assert.are.equals(2, test_support.rotation_state().calls)
  end)

  it("logout completes", function()
    assert.are.equals(200, logout_status)
  end)

  it("revokes the tokens of the cookie", function()
    assert.error_log_contains("[ &]token=r0[&,]")
    assert.error_log_contains("[ &]token=a0[&,]")
  end)

  it("revokes the tokens that the other requests have saved", function()
    assert.error_log_contains("[ &]token=r1[&,]")
    assert.error_log_contains("[ &]token=a1[&,]")
    assert.error_log_contains("[ &]token=r2[&,]")
    assert.error_log_contains("[ &]token=a2[&,]")
  end)
end)

describe("when revoking the original tokens takes longer than the refresh cache lifetime", function()
  test_support.start_server({
    token_response_expires_in = 0,
    token_rotation = true,
    delay_response = { revocation = 1300 },
    oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = { revocation_endpoint = "http://127.0.0.1/revocation" },
    },
    revocation_test = { exchange_once = true, stale_ttl = 2 },
  })
  teardown(test_support.stop_server)
  local _, _, cookie = test_support.login()
  local function request(path)
    local _, status = http.request({
      url = "http://127.0.0.1/default/" .. path,
      headers = { cookie = cookie },
      redirect = false,
    })
    return status
  end
  it("revokes the tokens of the stale cookie and its successor", function()
    assert.are.equals(200, request("t"))
    assert.are.equals(200, request("logout"))
    for _, token in ipairs({ "r0", "a0", "r1", "a1" }) do
      assert.error_log_contains("[ &]token=" .. token .. "[&,]")
    end
  end)
end)

describe("when a logout starts while a refresh of the tokens is in progress", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 2000 },
    oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = {
        revocation_endpoint = "http://127.0.0.1/revocation",
      },
    },
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  os.execute("sleep 2")

  -- the logout comes while the token endpoint still answers the refresh (r1 and a1)
  local results = test_support.race("/default/t", "/default/logout", 500, cookie)

  it("the refresh does not go on", function()
    assert.are_not.equals(200, results[1].status)
  end)

  it("logout completes", function()
    assert.are.equals(200, results[2].status)
  end)

  it("revokes the tokens of the refresh", function()
    assert.error_log_contains("[ &]token=r1[&,]")
    assert.error_log_contains("[ &]token=a1[&,]")
  end)

  it("does not use a refresh token twice", function()
    assert.are.equals(1, test_support.rotation_state().calls)
    assert.is_false(test_support.rotation_state().family_revoked)
  end)
end)

describe("when a logout starts while requests wait for a refresh of the tokens", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 2000 },
    oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = {
        revocation_endpoint = "http://127.0.0.1/revocation",
      },
    },
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  os.execute("sleep 2")

  -- two requests refresh at once, and the logout comes while the token endpoint answers
  local results = test_support.race("/parallel?n=2&path=%2Fdefault%2Ft", "/default/logout", 500, cookie)
  local refreshes = test_support.cjson_decode(results[1].body)

  it("none of the requests goes on with the tokens", function()
    for _, refresh in ipairs(refreshes) do
      assert.are_not.equals(200, refresh.status)
    end
    -- the request that waited does not take the tokens that the other one has published
    assert.is_not.error_log_contains("using the tokens that another request has already refreshed")
    assert.are.equals(200, results[2].status)
    assert.are.equals(1, test_support.rotation_state().calls)
  end)
end)

describe("when a logout does not wait for a refresh that is in progress", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 2000 },
    oidc_opts = {
      revoke_tokens_on_logout = true,
      refresh_lock_timeout = 0.3,
      discovery = {
        revocation_endpoint = "http://127.0.0.1/revocation",
      },
    },
    revocation_test = {
      fail_mode = "closed",
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)

  local _, _, cookie = test_support.login()
  os.execute("sleep 2")

  local results = test_support.race("/default/t", "/default/logout", 500, cookie)

  it("the refresh revokes the tokens that it got", function()
    assert.are_not.equals(200, results[1].status)
    assert.are.equals(200, results[2].status)
    assert.error_log_contains("[ &]token=r1[&,]")
    assert.error_log_contains("[ &]token=a1[&,]")
  end)
end)

for name, config in pairs({
  ["a delayed session save"] = { delay_response = { regenerated = 2300 } },
  ["a failed refresh publication"] = { refresh_publish_fails = true },
  ["both cache writes failing"] = { refresh_publish_fails = true, revoke_cache_fails = true },
}) do
  describe("logout with a stale cookie after " .. name, function()
    config.token_rotation = true
    config.token_response_expires_in = 0
    config.oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = { revocation_endpoint = "http://127.0.0.1/revocation" },
    }
    config.revocation_test = { exchange_once = true, stale_ttl = 2 }
    test_support.start_server(config)
    teardown(test_support.stop_server)
    local _, _, cookie = test_support.login()
    local function request(path)
      local _, status = http.request({
        url = "http://127.0.0.1/default/" .. path,
        headers = { cookie = cookie },
        redirect = false,
      })
      return status
    end
    it("protects the token family and reports missing revocation data", function()
      assert.are.equals(200, request("t"))
      assert.are.equals(401, request("t"))
      assert.are.equals(200, request("logout"))
      local state = test_support.rotation_state()
      assert.are.equals(1, state.calls)
      assert.is_false(state.family_revoked)
      assert.error_log_contains("[ &]token=r0[&,]")
      assert.error_log_contains("[ &]token=a0[&,]")
      if config.revoke_cache_fails then
        assert.error_log_contains("logout could not determine which successor tokens to revoke")
      else
        assert.error_log_contains("[ &]token=r1[&,]")
        assert.error_log_contains("[ &]token=a1[&,]")
      end
    end)
  end)
end

describe("logout on one instance while another one refreshes the tokens", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    shared_refresh_store = true,
    delay_response = { token = 1500 },
    oidc_opts = {
      revoke_tokens_on_logout = true,
      discovery = { revocation_endpoint = "http://127.0.0.1/revocation" },
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookie = test_support.login()
  os.execute("sleep 2")
  local results = test_support.race(":81/default/t", "/default/logout", 500, cookie)

  it("the tokens of the refresh are revoked", function()
    assert.are_not.equals(200, results[1].status)
    assert.are.equals(200, results[2].status)
    assert.are.equals(1, test_support.rotation_state().calls)
    assert.error_log_contains("[ &]token=r1[&,]")
    assert.error_log_contains("[ &]token=a1[&,]")
  end)
end)
