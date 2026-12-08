local http = require("socket.http")
local ltn12 = require("ltn12")
local test_support = require("test_support")
require 'busted.runner'()

describe("when the session cannot be saved at the start of the authorization", function()
  test_support.start_server({
    session_save_fails = true,
  })
  teardown(test_support.stop_server)

  test_support.fail_session_saves()

  local response_body = {}
  local _, status, headers = http.request({
    url = "http://127.0.0.1/default/t",
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })

  it("returns the error", function()
    assert.are.equals(401, status)
    assert.truthy(string.find(table.concat(response_body), "session save failed", 1, true))
  end)

  it("does not redirect to the OP", function()
    assert.is_nil(headers.location)
  end)
end)

describe("when the session cannot be saved while the callback is processed", function()
  test_support.start_server({
    session_save_fails = true,
  })
  teardown(test_support.stop_server)

  -- the authorization starts, and then the saves fail
  local _, _, start_headers = http.request({
    url = "http://127.0.0.1/default/t",
    redirect = false,
  })
  local state = test_support.grab(start_headers, "state")
  test_support.register_nonce(start_headers)
  test_support.fail_session_saves()

  local response_body = {}
  local _, status, headers = http.request({
    url = "http://127.0.0.1/default/redirect_uri?code=foo&state=" .. state,
    headers = { cookie = test_support.extract_cookies(start_headers) },
    redirect = false,
    sink = ltn12.sink.table(response_body),
  })

  it("returns the error", function()
    assert.are.equals(401, status)
    assert.truthy(string.find(table.concat(response_body), "session save failed", 1, true))
  end)

  it("does not redirect to the original URL", function()
    assert.is_nil(headers.location)
  end)

  it("does not set a session cookie", function()
    assert.is_nil(headers["set-cookie"])
  end)
end)
