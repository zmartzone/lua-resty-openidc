local http = require("socket.http")
local test_support = require("test_support")
require 'busted.runner'()

describe("if there is an active non-expired login", function()
  test_support.start_server()
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("no redirect occurs on the next call", function()
    assert.are.equals(200, status)
  end)
  it("the access token is returned by authenticate", function()
    assert.is_not.error_log_contains("authenticate didn't return any access token")
  end)
end)

-- see https://github.com/zmartzone/lua-resty-openidc/issues/121
describe("if there is an active non-expired login and renew is disabled explicitly", function()
  test_support.start_server({
    oidc_opts = {
      renew_access_token_on_expiry = false
    }
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("no redirect occurs on the next call", function()
    assert.are.equals(200, status)
  end)
  it("the access token is returned by authenticate", function()
    assert.is_not.error_log_contains("authenticate didn't return any access token")
  end)
end)

describe("if there is an active but expired login and refresh is not configured explicitly", function()
  test_support.start_server({
    token_response_expires_in = 0
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("no redirect occurs on the next call", function()
    assert.are.equals(200, status)
  end)
  it("the token gets refreshed", function()
    assert.error_log_contains("request body for token endpoint call: .*grant_type=refresh_token.*")
  end)
  -- token endpoint response contains id token by default
  it ("the id token gets refreshed", function()
    assert.error_log_contains("id_token refreshed")
  end)
  it("the access token is returned by authenticate", function()
    assert.is_not.error_log_contains("authenticate didn't return any access token")
  end)
end)

describe("if there is an active but expired login and refresh is enabled explicitly", function()
  test_support.start_server({
    token_response_expires_in = 0,
    oidc_opts = {
      renew_access_token_on_expiry = true
    }
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("no redirect occurs on the next call", function()
    assert.are.equals(200, status)
  end)
  it("the token gets refreshed", function()
    assert.error_log_contains("request body for token endpoint call: .*grant_type=refresh_token.*")
  end)
  it("the access token is returned by authenticate", function()
    assert.is_not.error_log_contains("authenticate didn't return any access token")
  end)
end)

describe("if there is an active but expired login and refresh is disabled explicitly", function()
  test_support.start_server({
    token_response_expires_in = 0,
    oidc_opts = {
      renew_access_token_on_expiry = false
    }
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("no redirect occurs on the next call", function()
    assert.are.equals(200, status)
  end)
  it("the token doesn't get refreshed", function()
    assert.is_not.error_log_contains("request body for token endpoint call: .*grant_type=refresh_token.*")
  end)
  it("no access token is returned by authenticate", function()
    assert.error_log_contains("authenticate didn't return any access token")
  end)
end)

describe("if there is an active but expired login and no refresh token", function()
  test_support.start_server({
    token_response_expires_in = 0,
    token_response_contains_refresh_token = "false"
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("a redirect occurs on the next call", function()
    assert.are.equals(302, status)
  end)
end)

-- https://github.com/zmartzone/lua-resty-openidc/issues/117
describe("if there is an active but expired login and refreshing it fails", function()
  test_support.start_server({
    token_response_expires_in = 0,
    refreshing_token_fails = "true",
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("a redirect occurs on the next call", function()
    assert.are.equals(302, status)
  end)
end)

describe("if token refresh doesn't add a new id_token", function()
  test_support.start_server({
    token_response_expires_in = 0,
    refresh_response_contains_id_token = "false",
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it("no redirect occurs on the next call", function()
    assert.are.equals(200, status)
  end)
  it ("the id token doesn't get refreshed", function()
    assert.is_not.error_log_contains("id_token refreshed")
  end)
  it("the access token is returned by authenticate", function()
    assert.is_not.error_log_contains("authenticate didn't return any access token")
  end)
end)

describe("if refresh contains an invalid id_token", function()
  test_support.start_server({
    token_response_expires_in = 0,
    remove_refresh_id_token_claims = { "iss" }
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local _, status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  it ("the id token doesn't get refreshed", function()
    assert.is_not.error_log_contains("id_token refreshed")
  end)
  it("the tokens are rejected", function()
    assert.error_log_contains("invalid id token, discarding tokens returned while refreshing")
  end)
  it("the access token is discarded", function()
    assert.error_log_contains("lost access token")
  end)
end)

describe("if another request has already refreshed and saved the session", function()
  test_support.start_server({
    token_response_expires_in = 10,
    oidc_opts = { access_token_expires_leeway = 100 },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local function request()
    local _, status = http.request({
      url = "http://localhost/default/t",
      redirect = false,
      headers = { cookie = cookies },
    })
    return status
  end
  -- the first request refreshes the token and exchanges the session for a new one
  local first_status = request()
  -- the second request still carries the cookie that was exchanged
  local second_status = request()
  it("neither request is redirected", function()
    assert.are.equals(200, first_status)
    assert.are.equals(200, second_status)
  end)
  it("the second request goes on with the tokens it got", function()
    assert.error_log_contains("session was already saved by another request")
  end)
end)

describe("if requests with the same session refresh the tokens at once", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 500 },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 4)
  local state = test_support.rotation_state()
  it("none of the requests is redirected", function()
    for _, result in ipairs(results) do
      assert.are.equals(200, result.status)
    end
  end)
  it("the token endpoint is called once", function()
    assert.are.equals(1, state.calls)
  end)
  it("the refresh token is not used concurrently", function()
    assert.is_false(state.concurrent)
  end)
  it("the token family is not revoked", function()
    assert.is_false(state.family_revoked)
  end)
  it("a request that is made later can use the session", function()
    local cookie = test_support.saved_cookie(results)
    assert.is_not_nil(cookie)
    os.execute("sleep 2")
    local _, status = http.request({
      url = "http://localhost/default/t",
      redirect = false,
      headers = { cookie = cookie },
    })
    assert.are.equals(200, status)
    assert.is_false(test_support.rotation_state().family_revoked)
    assert.are.equals(2, test_support.rotation_state().calls)
  end)
end)

describe("if the refresh dictionary is not declared", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    no_refresh_dict = true,
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 1)
  local cookie = test_support.saved_cookie(results)
  local _, second_status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookie },
  })
  local state = test_support.rotation_state()
  it("a warning says that the refreshes are not coordinated", function()
    assert.error_log_contains("the shared dictionary `refresh` is not declared")
  end)
  it("the request after a refresh does not refresh the tokens again", function()
    assert.are.equals(200, results[1].status)
    assert.are.equals(200, second_status)
    assert.are.equals(1, state.calls)
  end)
end)

describe("if the tokens of another refresh have expired and the refresh token is not rotated", function()
  test_support.start_server({
    token_response_expires_in = 0,
    refresh_keeps_token = true,
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local function request(cookie)
    local _, status = http.request({
      url = "http://localhost/default/t",
      redirect = false,
      headers = { cookie = cookie },
    })
    return status
  end
  local results = test_support.parallel("/default/t", cookies, 1)
  local status = request(test_support.saved_cookie(results))
  it("the expired tokens are not reused", function()
    assert.are.equals(200, status)
    local _, refreshes = test_support.load("/tmp/server/logs/error.log"):gsub("Received token request:[^\n]*grant_type=refresh_token", "")
    assert.are.equals(2, refreshes)
  end)
end)

for _, no_dict in ipairs({ true, false }) do
  local scenario = no_dict and "without a refresh dictionary" or "when publication failed"
  describe("a stale session " .. scenario, function()
    test_support.start_server({
      token_response_expires_in = 0,
      token_rotation = true,
      no_refresh_dict = no_dict,
      refresh_publish_fails = not no_dict,
      revocation_test = { exchange_once = true },
    })
    teardown(test_support.stop_server)
    local _, _, cookie = test_support.login()
    local function request()
      return http.request({
        url = "http://127.0.0.1/default/t",
        headers = { cookie = cookie },
        redirect = false,
      })
    end
    it("does not redeem the spent refresh token on a cache miss", function()
      local _, first = request()
      local _, second, headers = request()
      assert.are.equals(200, first)
      assert.are.equals(401, second)
      assert.is_nil(headers.location)
      assert.error_log_contains("retry with the latest session cookie")
      local state = test_support.rotation_state()
      assert.are.equals(1, state.calls)
      assert.is_false(state.family_revoked)
    end)
  end)
end

describe("if a refresh does not get the lock in time", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 1500 },
    oidc_opts = {
      refresh_lock_timeout = 0.2,
    },
    revocation_test = {
      exchange_once = true,
      stale_ttl = 2,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 2)
  local state = test_support.rotation_state()
  it("the request that waited is not refreshed with the spent refresh token", function()
    assert.error_log_contains("unable to coordinate the refresh: timeout")
    assert.are.equals(1, state.calls)
    assert.is_false(state.concurrent)
    assert.is_false(state.family_revoked)
  end)
  it("only the refresh owner sets a cookie, which still works after cache expiry", function()
    local owner, waiter = results[1], results[2]
    if owner.status ~= 200 then
      owner, waiter = waiter, owner
    end
    assert.are.equals(200, owner.status)
    assert.are.equals(401, waiter.status)
    assert.is_nil(waiter.cookie)
    local cookie = test_support.saved_cookie({ owner })
    assert.is_not_nil(cookie)
    os.execute("sleep 3")
    local _, status = http.request({
      url = "http://127.0.0.1/default/t",
      headers = { cookie = cookie },
      redirect = false,
    })
    assert.are.equals(200, status)
    local after = test_support.rotation_state()
    assert.are.equals(2, after.calls)
    assert.is_false(after.family_revoked)
  end)
end)

for name, opts in pairs({
  ["client ID"] = { client_id = "another-client" },
  ["issuer"] = { discovery = { issuer = "https://another-issuer.example" } },
}) do
  describe("when the same opaque refresh token is used with a different " .. name, function()
    test_support.start_server({
      token_response_expires_in = 10,
      oidc_opts = { access_token_expires_leeway = 100 },
      access_token_opts = opts,
      refresh_response_contains_id_token = "false",
    })
    teardown(test_support.stop_server)
    local _, _, cookie = test_support.login()
    local function request(path)
      local _, status = http.request({
        url = "http://127.0.0.1" .. path,
        headers = { cookie = cookie },
        redirect = false,
      })
      return status
    end
    it("performs a separate refresh for each client and issuer", function()
      assert.are.equals(200, request("/default/t"))
      assert.are.equals(200, request("/access_token"))
      local _, calls = test_support.load("/tmp/server/logs/error.log"):gsub("Received token request:[^\n]*grant_type=refresh_token", "")
      assert.are.equals(2, calls)
    end)
  end)
end

describe("when a stale cookie outlives the refreshed access token", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    revocation_test = { exchange_once = true, stale_ttl = 4 },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 1)
  local current_cookie = test_support.saved_cookie(results)
  os.execute("sleep 2")
  local _, status, headers = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = cookies },
  })
  local before = test_support.rotation_state()

  -- After the cached r0 -> r1 result expires, the browser must still be able to use r1.
  os.execute("sleep 3")
  local _, current_status = http.request({
    url = "http://localhost/default/t",
    redirect = false,
    headers = { cookie = current_cookie },
  })
  local after = test_support.rotation_state()
  it("asks the stale request to retry without consuming r1 or starting authorization", function()
    assert.are.equals(200, results[1].status)
    assert.are.equals(401, status)
    assert.is_nil(headers.location)
    assert.error_log_contains("retry with the latest session cookie")
    assert.are.equals(1, before.calls)
    assert.are.equals("r1", before.current)
  end)
  it("lets the current cookie rotate r1 after cache expiry", function()
    assert.are.equals(200, current_status)
    assert.are.equals(2, after.calls)
    assert.are.equals("r2", after.current)
    assert.is_false(after.family_revoked)
  end)
end)

describe("if the lock of a refresh expires while the refresh is in progress", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 2500 },
    oidc_opts = {
      refresh_lock_exptime = 1,
    },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 2)
  local state = test_support.rotation_state()
  it("the request that waited does not use the refresh token again", function()
    assert.error_log_contains("the refresh of another request did not finish")
    assert.are.equals(1, state.calls)
    assert.is_false(state.family_revoked)
  end)
end)

describe("if the refresh of a request fails while others wait for it", function()
  test_support.start_server({
    token_response_expires_in = 2,
    refreshing_token_fails = "true",
    delay_response = { token = 1000 },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 3)
  it("the requests that waited do not try the refresh token again", function()
    local _, refreshes = test_support.load("/tmp/server/logs/error.log"):gsub("Received token request:[^\n]*grant_type=refresh_token", "")
    assert.are.equals(1, refreshes)
    assert.error_log_contains("the refresh of another request failed")
    for _, result in ipairs(results) do
      assert.are_not.equals(200, result.status)
    end
  end)
end)

describe("if the result of a refresh cannot be published", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    refresh_publish_fails = true,
    delay_response = { token = 1000 },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.parallel("/default/t", cookies, 3)
  local state = test_support.rotation_state()
  it("the requests that waited do not use the refresh token again", function()
    assert.error_log_contains("the refresh of another request has an unknown outcome")
    assert.are.equals(1, state.calls)
    assert.is_false(state.family_revoked)
  end)
  it("the request that refreshed goes on", function()
    local ok = 0
    for _, result in ipairs(results) do
      if result.status == 200 then
        ok = ok + 1
      end
    end
    assert.are.equals(1, ok)
  end)
end)

describe("if a request arrives after the lock of a refresh in progress has expired", function()
  test_support.start_server({
    token_response_expires_in = 2,
    token_rotation = true,
    delay_response = { token = 2500 },
    oidc_opts = {
      refresh_lock_exptime = 1,
    },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 2")
  local results = test_support.race("/default/t", "/default/t", 1500, cookies)
  local state = test_support.rotation_state()
  it("the late request does not use the refresh token again", function()
    assert.error_log_contains("the refresh of another request did not finish")
    assert.are.equals(1, state.calls)
    assert.is_false(state.family_revoked)
    assert.are.equals(200, results[1].status)
    assert.are_not.equals(200, results[2].status)
  end)
end)

describe("when exchange_once is disabled and concurrent refreshes reach the chain limit", function()
  test_support.start_server({
    token_response_expires_in = 0,
    token_rotation = true,
    delay_response = { token = 500 },
    revocation_test = {
      exchange_once = false,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local results = test_support.parallel("/default/t", cookies, 5)
  local state = test_support.rotation_state()
  it("three of them refresh, the others fail, and no refresh token is used twice", function()
    local ok = 0
    for _, result in ipairs(results) do
      if result.status == 200 then
        ok = ok + 1
      end
    end
    assert.are.equals(3, ok)
    assert.are.equals(3, state.calls)
    assert.is_false(state.concurrent)
    assert.is_false(state.family_revoked)
  end)
end)

describe("if requests refresh the tokens at once that the leeway makes expired when they are issued", function()
  test_support.start_server({
    token_response_expires_in = 10,
    token_rotation = true,
    delay_response = { token = 500 },
    oidc_opts = {
      access_token_expires_leeway = 100,
    },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 0.5")
  local results = test_support.parallel("/default/t", cookies, 4)
  local state = test_support.rotation_state()
  it("they share one refresh as the OP still accepts the tokens", function()
    for _, result in ipairs(results) do
      assert.are.equals(200, result.status)
    end
    assert.are.equals(1, state.calls)
    assert.is_false(state.family_revoked)
  end)
end)

describe("if requests refresh the tokens at once that were expired when they were issued", function()
  test_support.start_server({
    token_response_expires_in = 0,
    token_rotation = true,
    delay_response = { token = 500 },
    revocation_test = {
      exchange_once = true,
    },
  })
  teardown(test_support.stop_server)
  local _, _, cookies = test_support.login()
  os.execute("sleep 1.5")
  local results = test_support.parallel("/default/t", cookies, 3)
  local state = test_support.rotation_state()
  it("only the owner rotates the token, even if the other requests opened before it saved", function()
    local statuses = { results[1].status, results[2].status, results[3].status }
    table.sort(statuses)
    assert.are.same({ 200, 401, 401 }, statuses)
    assert.are.equals(1, state.calls)
    assert.is_false(state.concurrent)
    assert.is_false(state.family_revoked)
  end)
end)

for name, case in pairs({
  ["refresh_lock_exptime is zero"] = {
    opts = { refresh_lock_exptime = 0 },
    err = "refresh_lock_exptime must be a positive number",
  },
  ["refresh_lock_timeout is negative"] = {
    opts = { refresh_lock_timeout = -1 },
    -- the hyphen is a pattern character
    err = "refresh_lock_timeout must be a non%-negative number",
  },
}) do
  describe("if " .. name, function()
    test_support.start_server({
      token_response_expires_in = 2,
      token_rotation = true,
      oidc_opts = case.opts,
      revocation_test = {
        exchange_once = true,
      },
    })
    teardown(test_support.stop_server)
    local _, _, cookies = test_support.login()
    os.execute("sleep 2")
    local _, status = http.request({
      url = "http://localhost/default/t",
      redirect = false,
      headers = { cookie = cookies },
    })
    local state = test_support.rotation_state()
    it("the refresh fails without using the refresh token", function()
      assert.are_not.equals(200, status)
      assert.error_log_contains(case.err)
      assert.are.equals(0, state.calls)
    end)
  end)
end

-- opts.timeout is in milliseconds; the lock outlasts the three timeouts of a call
for name, case in pairs({
  ["a number"] = { timeout = 3000, lifetime = 10 },
  ["a table"] = { timeout = { connect = 1000, send = 2000, read = 3000 }, lifetime = 7 },
}) do
  describe("if opts.timeout is " .. name, function()
    test_support.start_server({
      token_response_expires_in = 2,
      token_rotation = true,
      delay_response = { token = 1500 },
      oidc_opts = {
        timeout = case.timeout,
      },
      revocation_test = {
        exchange_once = true,
      },
    })
    teardown(test_support.stop_server)
    local _, _, cookies = test_support.login()
    os.execute("sleep 2")
    local results = test_support.race("/default/t", "/lock-ttl", 500, cookies)
    it("the lock lasts the three timeouts in seconds", function()
      local ttl = tonumber(results[2].body)
      assert.is_truthy(ttl)
      assert.is_true(ttl > case.lifetime - 2 and ttl <= case.lifetime)
    end)
  end)
end

describe("if requests with the same session refresh the tokens at once on two instances", function()
  for name, case in pairs({
    ["with a shared refresh store"] = { shared = true, calls = 1 },
    ["without one"] = { shared = false, calls = 2 },
  }) do
    describe(name, function()
      test_support.start_server({
        token_response_expires_in = 2,
        token_rotation = true,
        shared_refresh_store = true,
        -- without a refresh store each instance only has its own shared dictionary
        remove_refresh_store = not case.shared,
        delay_response = { token = 500 },
      })
      teardown(test_support.stop_server)
      local _, _, cookies = test_support.login()
      os.execute("sleep 2")
      local results = test_support.race("/default/t", ":81/default/t", 50, cookies)
      local state = test_support.rotation_state()
      it("the token endpoint is called as often as expected", function()
        assert.are.equals(case.calls, state.calls)
      end)
      if case.shared then
        it("both requests go on and the token family is not revoked", function()
          assert.are.equals(200, results[1].status)
          assert.are.equals(200, results[2].status)
          assert.is_false(state.concurrent)
          assert.is_false(state.family_revoked)
        end)
        it("the cookie of either instance can be used later", function()
          os.execute("sleep 2")
          local _, status = http.request({
            url = "http://127.0.0.1/default/t",
            redirect = false,
            headers = { cookie = test_support.saved_cookie({ results[2] }) },
          })
          assert.are.equals(200, status)
          local later = test_support.rotation_state()
          assert.are.equals(2, later.calls)
          assert.is_false(later.family_revoked)
        end)
      else
        it("the refresh token is used twice", function()
          assert.is_true(state.family_revoked)
        end)
      end
    end)
  end
end)

-- a request must not go on uncoordinated when the refresh store fails
for name, case in pairs({
  ["the result cannot be read"] = { fails = "get:openidc.refresh.result", err = "unable to read the refresh store: connection refused" },
  ["the lock cannot be taken"] = { fails = "add:", err = "unable to lock the refresh: connection refused" },
  ["the state cannot be read"] = { fails = "get:openidc.refresh.state", err = "unable to read the refresh store: connection refused" },
  ["the state cannot be written"] = { fails = "set:openidc.refresh.state", err = "unable to record the refresh: connection refused" },
  ["the logout cannot be read"] = { fails = "get:openidc.refresh.logout", err = "unable to read the refresh store: connection refused" },
}) do
  describe("if the refresh store fails and " .. name, function()
    test_support.start_server({
      token_response_expires_in = 2,
      token_rotation = true,
      shared_refresh_store = true,
    })
    teardown(test_support.stop_server)
    local _, _, cookies = test_support.login()
    os.execute("sleep 2")
    local function request()
      local _, status, headers = http.request({
        url = "http://127.0.0.1/default/t",
        redirect = false,
        headers = { cookie = cookies },
      })
      return status, headers
    end
    test_support.fail_refresh_store(case.fails)
    local status, headers = request()
    local calls = test_support.rotation_state().calls
    test_support.fail_refresh_store("no%20call")
    local later_status = request()
    it("the request fails without using the refresh token or starting an authorization", function()
      assert.are.equals(401, status)
      assert.is_nil(headers.location)
      assert.are.equals(0, calls)
      assert.error_log_contains("unable to coordinate the refresh: " .. case.err)
    end)
    it("a request can refresh the tokens once the store is back", function()
      assert.are.equals(200, later_status)
      assert.are.equals(1, test_support.rotation_state().calls)
    end)
  end)
end

for name, case in pairs({
  ["is not a table"] = { store = "redis", err = "refresh_store must be a table" },
  ["lacks a method"] = { store = { get = true }, err = "refresh_store must have the method get" },
}) do
  describe("if refresh_store " .. name, function()
    test_support.start_server({
      token_response_expires_in = 2,
      token_rotation = true,
      oidc_opts = { refresh_store = case.store },
    })
    teardown(test_support.stop_server)
    local _, _, cookies = test_support.login()
    os.execute("sleep 2")
    local _, status = http.request({
      url = "http://127.0.0.1/default/t",
      redirect = false,
      headers = { cookie = cookies },
    })
    it("the refresh fails without using the refresh token", function()
      assert.are_not.equals(200, status)
      assert.error_log_contains(case.err)
      assert.are.equals(0, test_support.rotation_state().calls)
    end)
  end)
end
