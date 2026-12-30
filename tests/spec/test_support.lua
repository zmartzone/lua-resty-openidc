local http = require("socket.http")
local url = require("socket.url")
local serpent = require("serpent")

local test_support = {}

local DEFAULT_OIDC_CONFIG = {
   redirect_uri = "http://localhost/default/redirect_uri",
   logout_path = "/default/logout",
   discovery = {
      authorization_endpoint = "http://127.0.0.1/authorize",
      token_endpoint = "http://127.0.0.1/token",
      token_endpoint_auth_methods_supported = { "client_secret_post" },
      issuer = "http://127.0.0.1/",
      jwks_uri = "http://127.0.0.1/jwk",
      userinfo_endpoint = "http://127.0.0.1/user-info",
      id_token_signing_alg_values_supported = { "RS256", "HS256" },
   },
   client_id = "client_id",
   client_secret = "client_secret",
   ssl_verify = "no",
   keepalive = "yes"
}

local DEFAULT_ID_TOKEN = {
  sub = "subject",
  iss = "http://127.0.0.1/",
  aud = "client_id",
  iat = os.time(),
  exp = os.time() + 3600,
}

local DEFAULT_ACCESS_TOKEN = {
  exp = os.time() + 3600,
}

local DEFAULT_TOKEN_HEADER = {
  typ = "JWT",
  alg = "RS256",
}

function test_support.load(file_name)
  local file = assert(io.open(file_name, "r"))
  local content = file:read("*all")
  assert(file:close())
  return content;
end

function test_support.trim(s)
  return s:gsub("^%s*(.-)%s*$", "%1")
end

function test_support.self_signed_jwt(payload, alg, signature)
  local function b64url(s)
    local dkjson = require "dkjson"
    local mime = require "mime"
    return mime.b64(dkjson.encode(s)):gsub('+','-'):gsub('/','_'):gsub('=', '')
  end
  local header = b64url({
      typ = "JWT",
      alg = alg or "none"
  })
  return header .. "." .. b64url(payload) .. "." .. (signature or "")
end

local DEFAULT_JWT_SIGN_SECRET = test_support.load("/spec/private_rsa_key.pem")

local DEFAULT_JWK = test_support.load("/spec/rsa_key_jwk_with_x5c.json")

local DEFAULT_VERIFY_OPTS = {
}

local DEFAULT_INTROSPECTION_OPTS = {
  introspection_endpoint = "http://127.0.0.1/introspection",
  client_id = "client_id",
  client_secret = "client_secret",
  -- Most specs inspect the outgoing request, so caching is opt-in in tests.
  introspection_cache_ignore = true,
}

local DEFAULT_TOKEN_RESPONSE_EXPIRES_IN = "3600"

local DEFAULT_TOKEN_RESPONSE_CONTAINS_REFRESH_TOKEN = "true"
local DEFAULT_REFRESHING_TOKEN_FAILS = "false"
local DEFAULT_TOKEN_DPOP_NONCE_CHALLENGE = "false"
local DEFAULT_TOKEN_DPOP_NONCE_SUCCESS = "nil"
local DEFAULT_USERINFO_DPOP_NONCE_CHALLENGE = "false"
local DEFAULT_FAKE_ACCESS_TOKEN_SIGNATURE = "false"
local DEFAULT_FAKE_ID_TOKEN_SIGNATURE = "false"
local DEFAULT_BREAK_ID_TOKEN_SIGNATURE = "false"
local DEFAULT_NONE_ALG_ID_TOKEN_SIGNATURE = "false"
local DEFAULT_REFRESH_RESPONSE_CONTAINS_ID_TOKEN = "true"

local DEFAULT_UNAUTH_ACTION = "nil"

local DEFAULT_SHARE_OIDC_OPTS = "false"

local DEFAULT_DELAY_RESPONSE = "0"
local DEFAULT_INTROSPECTION_RESPONSE_STATUS = "200"

local DEFAULT_REVOCATION_TEST_ENABLED = "false"
local DEFAULT_REVOCATION_FAIL_MODE = '"closed"'
local DEFAULT_REVOCATION_SET_FAILS = "false"
local DEFAULT_REVOCATION_ROLLING_TIMEOUT = "nil"
local DEFAULT_REVOCATION_EXCHANGE_ONCE = "false"
local DEFAULT_REVOCATION_STALE_TTL = "30"
local DEFAULT_SESSION_START_FAILS = "false"
local DEFAULT_TOKEN_ROTATION = "false"
local DEFAULT_SESSION_SAVE_FAILS = "false"
local DEFAULT_REFRESH_PUBLISH_FAILS = "false"

local DEFAULT_INIT_TEMPLATE = [[
local test_globals = {}
local sign_secret = [=[
JWT_SIGN_SECRET]=]

if os.getenv('coverage') then
  require("luacov.runner")("/spec/luacov/settings.luacov")
end
if SESSION_START_FAILS then
  require("resty.session").start = function()
    return nil, "session start failed"
  end
end
if SESSION_SAVE_FAILS then
  -- the saves of the sessions fail once /fail-session-saves has been requested
  local session_methods = getmetatable(require("resty.session").new()).__index
  local save = session_methods.save
  session_methods.save = function(self, ...)
    if ngx.shared.revocation_test:get("fail_saves") then
      return nil, "session save failed"
    end
    return save(self, ...)
  end
end
if REFRESH_PUBLISH_FAILS then
  -- the shared dictionary cannot store the result of a refresh
  local dict = ngx.shared.refresh
  ngx.shared.refresh = setmetatable({}, { __index = function(_, name)
    return function(_, key, ...)
      if REVOKE_CACHE_FAILS and name == "safe_set" and key:find("^openidc%-refresh%-revoke:") then
        return nil, "no memory"
      end
      if name == "set" and key:find("^openidc%-refresh%-result:") then
        return nil, "no memory"
      end
      return dict[name](dict, key, ...)
    end
  end })
end
if SHARED_REFRESH_STORE then
  -- a refresh store that several instances share: the first instance holds the entries
  local function call(op, key, value, ttl)
    local client = require("resty.http").new()
    client:set_timeout(5000)
    local res, err = client:request_uri("http://127.0.0.1/refresh-store", {
      query = { op = op, key = key, value = value, ttl = ttl },
    })
    if not res then
      return nil, err
    end
    local reply = require("cjson").decode(res.body)
    return reply.value, reply.err
  end
  test_globals.refresh_store = setmetatable({}, { __index = function(_, op)
    return function(_, ...)
      return call(op, ...)
    end
  end })
end
test_globals.oidc = require "resty.openidc"
test_globals.cjson = require "cjson"
if FIXED_NGX_TIME ~= nil then
  local fixed_ngx_time = FIXED_NGX_TIME
  ngx.time = function()
    return fixed_ngx_time
  end
end
if FIXED_NGX_NOW ~= nil then
  local fixed_ngx_now = FIXED_NGX_NOW
  ngx.now = function()
    return fixed_ngx_now
  end
end
test_globals.delay = function(delay_response)
  if delay_response > 0 then
    ngx.sleep(delay_response / 1000)
  end
end
test_globals.b64url = function(s)
  return ngx.encode_base64(test_globals.cjson.encode(s)):gsub('+','-'):gsub('/','_'):gsub('=', '')
end
test_globals.create_jwt = function(payload, fake_signature)
  if not fake_signature then
    local jwt_content = {
      header = TOKEN_HEADER,
      payload = payload
    }
    local jwt = require "resty.jwt"
    if JWT_SIGN_WITH_RAW_HMAC then
      -- Construct an algorithm-confusion fixture without the JWT signer's
      -- intentional rejection of PEM key material as an HMAC secret.
      assert(jwt_content.header.alg == "HS256")
      local input = test_globals.b64url(jwt_content.header) .. "." ..
        test_globals.b64url(payload)
      local hmac = assert(require("resty.openssl.hmac").new(sign_secret, "sha256"))
      assert(hmac:update(input))
      local signature = ngx.encode_base64(assert(hmac:final()))
        :gsub('+', '-'):gsub('/', '_'):gsub('=', '')
      return input .. "." .. signature
    end
    return jwt:sign(sign_secret, jwt_content)
  else
    local header = test_globals.b64url({
        typ = "JWT",
        alg = "AB256"
    })
    return header .. "." .. test_globals.b64url(payload) .. "." ..
      test_globals.b64url("NOT_A_VALID_SIGNATURE")
  end
end
test_globals.query_decorator = function(req)
  req.query = "foo=bar"
  return req
end
test_globals.body_decorator = function(req)
  local body = ngx.decode_args(req.body)
  body.foo = "bar"
  req.body = ngx.encode_args(body)
  return req
end
test_globals.jwks = [=[JWK]=]
test_globals.session_opts = nil
if SHARED_REFRESH_STORE then
  -- the instances have to open the session cookies of each other
  test_globals.session_opts = { secret = "shared-by-the-instances" }
end
if REVOCATION_TEST_ENABLED then
  local revoked = ngx.shared.revocation_test
  test_globals.session_opts = {
    storage = "cookie",
    rolling_timeout = REVOCATION_ROLLING_TIMEOUT,
    -- observe the stub store directly instead of worker-local cached lookups
    revocation_cache_ttl = 0,
    revocation_error_cache_ttl = 0,
    revocation_fail_mode = REVOCATION_FAIL_MODE,
    exchange_once = REVOCATION_EXCHANGE_ONCE,
    stale_ttl = REVOCATION_STALE_TTL,
    revocation = {
      -- only if the key does not exist yet, which `exchange_once` needs
      add = function(_, _, key, value, ttl)
        if revoked:get("fail_adds") then
          return nil, "connection refused"
        end
        local ok = revoked:add(key, value, ttl)
        return ok
      end,
      set = function(_, _, key, value, ttl)
        if REVOCATION_SET_FAILS then
          return nil, "connection refused"
        end
        revoked:set(key, value, ttl)
        return true
      end,
      get = function(_, _, key)
        if revoked:get("fail_reads") then
          return nil, "connection refused"
        end
        return revoked:get(key)
      end,
    },
  }
end
return test_globals
]]

local DEFAULT_CONFIG_TEMPLATE = [[
worker_processes  WORKER_PROCESSES;
pid       /tmp/server/logs/nginx.pid;
error_log /tmp/server/logs/error.log debug;

events {
    worker_connections  1024;
}

http {
    access_log /tmp/server/logs/access.log;
    lua_package_path '~/lua/?.lua;/tmp/server/conf/?.lua;;';
    lua_shared_dict discovery 1m;
    lua_shared_dict introspection INTROSPECTION_SHARED_DICT_SIZE;
    lua_shared_dict jwt_verification 1m;
    lua_shared_dict revocation_test 1m;
    REFRESH_SHARED_DICT
    init_by_lua_block {
        test_globals = require("test_globals")
    }

    resolver      8.8.8.8;
    default_type  application/octet-stream;
    server {
        log_subrequest on;

        listen      127.0.0.1:80;
        #listen     443 ssl;
        #ssl_certificate     certificate-chain.crt;
        #ssl_certificate_key private.key;

        location /jwt {
            content_by_lua_block {
                local jwt_token = test_globals.create_jwt(ACCESS_TOKEN, FAKE_ACCESS_TOKEN_SIGNATURE)
                ngx.header.content_type = 'text/plain'
                ngx.say(jwt_token)
            }
        }

        location /jwk {
            content_by_lua_block {
                ngx.log(ngx.ERR, "jwk uri_args: " .. test_globals.cjson.encode(ngx.req.get_uri_args()))
                ngx.header.content_type = 'application/json;charset=UTF-8'
                test_globals.delay(JWK_DELAY_RESPONSE)
                ngx.say(test_globals.jwks)
            }
        }

        location /t {
            echo "hello, world!";
        }

        location /default {
            access_by_lua_block {
              -- with SHARE_OIDC_OPTS the opts table is built once and reused
              -- across requests, modeling a deployment that defines opts at
              -- module/init scope rather than per request
              local opts = test_globals.shared_oidc_opts
              if not opts then
                opts = OIDC_CONFIG
                if SHARE_OIDC_OPTS then
                  test_globals.shared_oidc_opts = opts
                end
              end
              if REGENERATED_DELAY > 0 then
                opts.lifecycle = { on_regenerated = function() test_globals.delay(REGENERATED_DELAY) end }
              end
              opts.refresh_store = opts.refresh_store or USE_REFRESH_STORE and test_globals.refresh_store or nil
              if opts.decorate then
                opts.http_request_decorator = opts.decorate == "body" and test_globals.body_decorator or test_globals.query_decorator
              end
              if opts.test_saved_url then
                opts.lifecycle = { on_created = function(session, params)
                  local states = session:get("authorization_states")
                  states[params.state].original_url = opts.test_saved_url
                  session:set("authorization_states", states)
                  session:set("original_url", opts.test_saved_url)
                end }
              end
              local res, err, target, session = test_globals.oidc.authenticate(opts, nil, UNAUTH_ACTION, test_globals.session_opts)
              if err then
                ngx.status = 401
                ngx.log(ngx.ERR, "authenticate failed: " .. err)
                ngx.say("authenticate failed: " .. err)
                ngx.exit(ngx.HTTP_UNAUTHORIZED)
              end
              if not res or not res.access_token then
                ngx.log(ngx.ERR, "authenticate didn't return any access token")
              end
            }
            rewrite ^/default/(.*)$ /$1  break;
            proxy_pass http://localhost:80;
        }

        location /default-absolute {
            access_by_lua_block {
              local opts = OIDC_CONFIG
              if opts.decorate then
                opts.http_request_decorator = opts.decorate == "body" and test_globals.body_decorator or test_globals.query_decorator
              end
              local uri = ngx.var.scheme .. "://" .. ngx.var.host .. ngx.var.request_uri
              local res, err, target, session = test_globals.oidc.authenticate(opts, uri, UNAUTH_ACTION)
              if err then
                ngx.status = 401
                ngx.log(ngx.ERR, "authenticate failed: " .. err)
                ngx.say("authenticate failed: " .. err)
                ngx.exit(ngx.HTTP_UNAUTHORIZED)
              end
              if not res or not res.access_token then
                ngx.log(ngx.ERR, "authenticate didn't return any access token")
              end
            }
            rewrite ^/default-absolute/(.*)$ /$1  break;
            proxy_pass http://localhost:80;
        }

        location /token {
            content_by_lua_block {
                ngx.req.read_body()
                ngx.log(ngx.ERR, "Received token request: " .. ngx.req.get_body_data())
                local auth = ngx.req.get_headers()["Authorization"]
                ngx.log(ngx.ERR, "token authorization header: " .. (auth and auth or ""))
                local dpop = ngx.req.get_headers()["DPoP"]
                ngx.log(ngx.ERR, "token dpop header: " .. (dpop and dpop or ""))
                ngx.header.content_type = 'application/json;charset=UTF-8'
                if TOKEN_DPOP_NONCE_CHALLENGE then
                  local challenged = io.open("/tmp/token-dpop-nonce-challenged", "r")
                  if challenged then
                    assert(challenged:close())
                  else
                    challenged = assert(io.open("/tmp/token-dpop-nonce-challenged", "w"))
                    challenged:write("1")
                    assert(challenged:close())
                    ngx.status = 400
                    ngx.header["DPoP-Nonce"] = "token-nonce"
                    ngx.say('{"error":"use_dpop_nonce"}')
                    ngx.exit(400)
                  end
                end
                local args = ngx.req.get_post_args()
                local id_token
                if args.grant_type == "authorization_code" then
                  id_token = ID_TOKEN
                else
                  id_token = REFRESH_ID_TOKEN
                end
                local access_token = "a_token"
                local refresh_token = "r_token"
                local state = ngx.shared.revocation_test
                if TOKEN_ROTATION then
                  -- refresh token rotation with reuse detection: a refresh token that is
                  -- not the current one revokes the family, as does a concurrent refresh
                  access_token, refresh_token = "a0", "r0"
                  if args.grant_type == "authorization_code" then
                    state:set("rotation_current", 0)
                  else
                    state:incr("rotation_calls", 1, 0)
                    local inflight = state:incr("rotation_inflight", 1, 0)
                    if inflight > 1 then
                      state:set("rotation_concurrent", true)
                    end
                    local current = state:get("rotation_current")
                    if state:get("rotation_family_revoked") or args.refresh_token ~= "r" .. current then
                      state:set("rotation_family_revoked", true)
                      state:incr("rotation_inflight", -1)
                      ngx.status = 400
                      ngx.say('{"error":"invalid_grant","error_description":"Refresh token reuse detected"}')
                      ngx.exit(400)
                    end
                    current = state:incr("rotation_current", 1)
                    access_token, refresh_token = "a" .. current, "r" .. current
                  end
                end
                if args.grant_type == "authorization_code" then
                  local nonce_file = assert(io.open("/tmp/nonce", "r"))
                  id_token.nonce = nonce_file:read("*all")
                  assert(nonce_file:close())
                elseif not TOKEN_ROTATION then
                  if REFRESHING_TOKEN_FAILS then
                    ngx.status = 400
                    ngx.say('{"error":"invalid_grant","error_description":"Refresh token expired"}')
                    ngx.exit(400)
                  end
                  access_token = access_token .. "2"
                  if not REFRESH_KEEPS_TOKEN then
                    refresh_token = refresh_token .. "2"
                  end
                end
                local jwt_token
                if NONE_ALG_ID_TOKEN_SIGNATURE then
                  local header = test_globals.b64url({
                      typ = "JWT",
                      alg = "none"
                  })
                  jwt_token = header .. "." .. test_globals.b64url(id_token) .. "."
                else
                  jwt_token = test_globals.create_jwt(id_token, FAKE_ID_TOKEN_SIGNATURE)
                  if BREAK_ID_TOKEN_SIGNATURE then
                    -- Change a full six-bit group, preserving canonical Base64URL.
                    jwt_token = jwt_token:gsub("^(.-%..-%.)(.)", function(prefix, first)
                      return prefix .. (first == "A" and "B" or "A")
                    end, 1)
                  end
                end
                local token_response = {
                  access_token = access_token,
                  expires_in = TOKEN_RESPONSE_EXPIRES_IN,
                  refresh_token = TOKEN_RESPONSE_CONTAINS_REFRESH_TOKEN and refresh_token or nil,
                }
                token_response.token_type = TOKEN_RESPONSE_TOKEN_TYPE or (dpop and "DPoP" or "Bearer")
                if args.grant_type == "authorization_code" or REFRESH_RESPONSE_CONTAINS_ID_TOKEN then
                  token_response.id_token = jwt_token
                end
                if TOKEN_DPOP_NONCE_SUCCESS then
                  ngx.header["DPoP-Nonce"] = TOKEN_DPOP_NONCE_SUCCESS
                end
                test_globals.delay(TOKEN_DELAY_RESPONSE)
                if TOKEN_ROTATION and args.grant_type ~= "authorization_code" then
                  state:incr("rotation_inflight", -1)
                end
                ngx.say(test_globals.cjson.encode(token_response))
            }
        }

        location /par {
            content_by_lua_block {
                ngx.req.read_body()
                ngx.log(ngx.ERR, "Received par request: " .. ngx.req.get_body_data())
                local auth = ngx.req.get_headers()["Authorization"]
                ngx.log(ngx.ERR, "par authorization header: " .. (auth and auth or ""))
                ngx.header.content_type = 'application/json;charset=UTF-8'
                ngx.status = 201
                ngx.say(test_globals.cjson.encode({
                  request_uri = "urn:ietf:params:oauth:request_uri:test",
                  expires_in = 90,
                }))
            }
        }

        location /par-200 {
            content_by_lua_block {
                ngx.req.read_body()
                ngx.log(ngx.ERR, "Received par request: " .. ngx.req.get_body_data())
                ngx.header.content_type = 'application/json;charset=UTF-8'
                ngx.status = 200
                ngx.say(test_globals.cjson.encode({
                  request_uri = "urn:ietf:params:oauth:request_uri:test-200",
                  expires_in = 90,
                }))
            }
        }

        location /par-no-request-uri {
            content_by_lua_block {
                ngx.header.content_type = 'application/json;charset=UTF-8'
                ngx.status = 201
                ngx.say(test_globals.cjson.encode({
                  expires_in = 90,
                }))
            }
        }

        location /par-invalid-json {
            content_by_lua_block {
                ngx.header.content_type = 'application/json;charset=UTF-8'
                ngx.status = 201
                ngx.say('INVALID JSON.')
            }
        }

        location /verify_bearer_token {
            content_by_lua_block {
                local opts = VERIFY_OPTS
                if opts.decorate then
                  opts.http_request_decorator = test_globals.query_decorator
                end
                local json, err, token = test_globals.oidc.bearer_jwt_verify(opts)
                if err then
                  ngx.status = 401
                  ngx.log(ngx.ERR, "Invalid token: " .. err)
                else
                  ngx.status = 204
                  ngx.log(ngx.ERR, "Valid token: " .. test_globals.cjson.encode(json))
                end
            }
        }

        location /verify_bearer_token_audience_a {
            content_by_lua_block {
                local opts = VERIFY_OPTS
                local validators = require("resty.jwt-validators")
                local json, err, token = test_globals.oidc.bearer_jwt_verify(opts, {
                  aud = validators.equals("api-a")
                })
                if err then
                  ngx.status = 401
                  ngx.log(ngx.ERR, "Invalid token for api-a: " .. err)
                else
                  ngx.status = 204
                  ngx.log(ngx.ERR, "Valid token for api-a: " .. test_globals.cjson.encode(json))
                end
            }
        }

        location /verify_bearer_token_audience_b {
            content_by_lua_block {
                local opts = VERIFY_OPTS
                local validators = require("resty.jwt-validators")
                local json, err, token = test_globals.oidc.bearer_jwt_verify(opts, {
                  aud = validators.equals("api-b")
                })
                if err then
                  ngx.status = 401
                  ngx.log(ngx.ERR, "Invalid token for api-b: " .. err)
                else
                  ngx.status = 204
                  ngx.log(ngx.ERR, "Valid token for api-b: " .. test_globals.cjson.encode(json))
                end
            }
        }

        location /discovery {
            content_by_lua_block {
                ngx.log(ngx.ERR, "discovery uri_args: " .. test_globals.cjson.encode(ngx.req.get_uri_args()))
                ngx.header.content_type = 'application/json;charset=UTF-8'
                test_globals.delay(DISCOVERY_DELAY_RESPONSE)
                ngx.say([=[{
  "authorization_endpoint": "http://127.0.0.1/authorize",
  "token_endpoint": "http://127.0.0.1/token",
  "token_endpoint_auth_methods_supported": [ "client_secret_post" ],
  "issuer": "http://127.0.0.1/",
  "jwks_uri": "http://127.0.0.1/jwk"
}]=])
            }
        }

        location /discovery-unavailable {
            content_by_lua_block {
                ngx.log(ngx.ERR, "discovery-unavailable request")
                ngx.status = 503
                ngx.say("service unavailable")
            }
        }

        location /user-info {
            content_by_lua_block {
                test_globals.delay(USERINFO_DELAY_RESPONSE)
                local auth = ngx.req.get_headers()["Authorization"]
                ngx.log(ngx.ERR, "userinfo authorization header: " .. (auth and auth or ""))
                local dpop = ngx.req.get_headers()["DPoP"]
                ngx.log(ngx.ERR, "userinfo dpop header: " .. (dpop and dpop or ""))
                ngx.header.content_type = 'application/json;charset=UTF-8'
                if USERINFO_DPOP_NONCE_CHALLENGE then
                  local challenged = io.open("/tmp/userinfo-dpop-nonce-challenged", "r")
                  if challenged then
                    assert(challenged:close())
                  else
                    challenged = assert(io.open("/tmp/userinfo-dpop-nonce-challenged", "w"))
                    challenged:write("1")
                    assert(challenged:close())
                    ngx.status = 401
                    ngx.header["DPoP-Nonce"] = "userinfo-nonce"
                    ngx.say('{"error":"use_dpop_nonce"}')
                    ngx.exit(401)
                  end
                end
                ngx.say(test_globals.cjson.encode(USERINFO))
            }
        }

        location /user-info-signed {
            content_by_lua_block {
                local auth = ngx.req.get_headers()["Authorization"]
                ngx.header.content_type = 'application/jwt;charset=UTF-8'
                local signed_userinfo = test_globals.create_jwt(USERINFO)
                ngx.print(signed_userinfo)
            }
        }

        location /introspection {
            content_by_lua_block {
                ngx.req.read_body()
                ngx.log(ngx.ERR, "Received introspection request: " .. ngx.req.get_body_data())
                local auth = ngx.req.get_headers()["Authorization"]
                ngx.log(ngx.ERR, "introspection authorization header: " .. (auth and auth or ""))
                local cookie = ngx.req.get_headers()["Cookie"]
                if cookie then
                  if type(cookie) == "string" then
                    cookie = { cookie }
                  end
                  for _, c in ipairs(cookie) do
                    ngx.log(ngx.ERR, "cookie " .. c .. " in introspection call")
                  end
                else
                  ngx.log(ngx.ERR, "no cookie in introspection call")
                end
                ngx.header.content_type = 'application/json;charset=UTF-8'
                test_globals.delay(INTROSPECTION_DELAY_RESPONSE)
                ngx.status = INTROSPECTION_RESPONSE_STATUS
                ngx.say(test_globals.cjson.encode(INTROSPECTION_RESPONSE))
            }
        }

        location /introspect {
            content_by_lua_block {
                if LOG_INTROSPECTION_WORKER then
                  ngx.log(ngx.ERR, "Introspection client worker: " .. ngx.worker.pid())
                end
                local opts = INTROSPECTION_OPTS
                if opts.decorate then
                  opts.http_request_decorator = test_globals.body_decorator
                end
                local json, err, endpoint_status, failure =
                  test_globals.oidc.introspect(opts)
                if endpoint_status then
                  ngx.header["X-Introspection-Endpoint-Status"] = endpoint_status
                end
                if failure then
                  ngx.header["X-Introspection-Failure-Kind"] = failure.kind
                  ngx.header["X-Introspection-Client-Status"] = failure.http_status
                end
                if err then
                  ngx.status = failure and failure.http_status or 500
                  ngx.log(ngx.ERR, "Introspection error: " .. err ..
                    ", endpoint_status=" .. tostring(endpoint_status) ..
                    ", kind=" .. (failure and failure.kind or "unknown") ..
                    ", client_status=" ..
                      tostring(failure and failure.http_status))
                else
                  ngx.header.content_type = 'application/json;charset=UTF-8'
                  ngx.say(test_globals.cjson.encode(json))
                end
            }
        }

        location /evict-introspection-coordination {
            content_by_lua_block {
                local dict = ngx.shared.introspection
                local filler = string.rep("x", 1024)
                local forced = false
                for i = 1, 4096 do
                  local ok, err, forcible = dict:set(
                    "introspection-test-filler:" .. i, filler)
                  if not ok then
                    ngx.status = 500
                    ngx.say("failed to fill introspection dictionary: " .. err)
                    return
                  end
                  forced = forced or forcible

                  local has_coordination_state = false
                  for _, key in ipairs(dict:get_keys(0)) do
                    if key:find("^openidc%-introspection%-lock:") or
                        key:find("^openidc%-introspection%-result:") then
                      has_coordination_state = true
                      break
                    end
                  end
                  if forced and not has_coordination_state then
                    ngx.say("evicted")
                    return
                  end
                end
                ngx.status = 500
                ngx.say("coordination state was not evicted")
            }
        }

        location /access_token {
            content_by_lua_block {
                local access_token, err = test_globals.oidc.access_token(ACCESS_TOKEN_OPTS, test_globals.session_opts)
                if not access_token then
                  ngx.status = 401
                  ngx.log(ngx.ERR, "access_token error: " .. (err or 'no message'))
                  ngx.say("access_token failed: " .. (err or 'no message'))
                else
                  ngx.header.content_type = 'text/plain'
                  ngx.say(access_token)
                end
            }
        }

        location /revoke_tokens {
          content_by_lua_block {
              local opts = OIDC_CONFIG
              local res, err, target, session = test_globals.oidc.authenticate(opts, nil, UNAUTH_ACTION)
              local r = test_globals.oidc.revoke_tokens(opts, session)
              ngx.header.content_type = 'text/plain'
              ngx.say('revoke-result: ' .. tostring(r))
          }
        }

        location /fail-session-saves {
            content_by_lua_block {
                ngx.shared.revocation_test:set("fail_saves", true)
                ngx.say("session saves now fail")
            }
        }

        location /parallel {
            content_by_lua_block {
                -- requests the path with the cookie of this request, all at once
                local http = require("resty.http")
                local cookie = ngx.req.get_headers()["Cookie"]
                local threads = {}
                for i = 1, tonumber(ngx.var.arg_n) do
                    threads[i] = ngx.thread.spawn(function()
                        local client = http.new()
                        client:set_timeout(20000)
                        local res, err = client:request_uri("http://127.0.0.1" .. ngx.unescape_uri(ngx.var.arg_path),
                                                            { headers = { Cookie = cookie } })
                        if not res then
                            return { err = err }
                        end
                        return { status = res.status, cookie = res.headers["Set-Cookie"] }
                    end)
                end
                local results = {}
                for i = 1, #threads do
                    local _, result = ngx.thread.wait(threads[i])
                    results[i] = result
                end
                ngx.say(test_globals.cjson.encode(results))
            }
        }

        location /race {
            content_by_lua_block {
                -- requests the first path at once and the second one after a delay, with the
                -- cookie of this request
                local http = require("resty.http")
                local cookie = ngx.req.get_headers()["Cookie"]
                local function request(path)
                    local client = http.new()
                    client:set_timeout(20000)
                    local res, err = client:request_uri("http://127.0.0.1" .. path,
                                                        { headers = { Cookie = cookie } })
                    return res and { status = res.status, cookie = res.headers["Set-Cookie"], body = res.body } or { err = err }
                end
                local first = ngx.thread.spawn(request, ngx.unescape_uri(ngx.var.arg_first))
                ngx.sleep(tonumber(ngx.var.arg_delay) / 1000)
                local second = ngx.thread.spawn(request, ngx.unescape_uri(ngx.var.arg_second))
                local _, r1 = ngx.thread.wait(first)
                local _, r2 = ngx.thread.wait(second)
                ngx.say(test_globals.cjson.encode({ r1, r2 }))
            }
        }

        location /lock-ttl {
            content_by_lua_block {
                -- the remaining lifetime of the lock of a refresh that is running
                local dict = ngx.shared.refresh
                for _, key in ipairs(dict:get_keys()) do
                    if key:find("^openidc%-refresh%-lock:") then
                        return ngx.say(dict:ttl(key))
                    end
                end
                ngx.say("none")
            }
        }

        location /refresh-store {
            content_by_lua_block {
                -- the entries of SHARED_REFRESH_STORE
                local entries = ngx.shared.revocation_test
                local args = ngx.req.get_uri_args()
                local op, key = args.op, "refresh-store:" .. args.key
                local value, err
                local fails = entries:get("refresh_store_fails")
                if fails and (op .. ":" .. args.key):find(fails) then
                    err = "connection refused"
                elseif op == "compare_and_delete" then
                    if entries:get(key) == args.value then
                        entries:delete(key)
                    end
                    value = true
                elseif op == "expire" then
                    value, err = entries:expire(key, tonumber(args.value))
                else
                    value, err = entries[op](entries, key, args.value, tonumber(args.ttl))
                end
                ngx.say(test_globals.cjson.encode({ value = value, err = err }))
            }
        }

        location /fail-refresh-store {
            content_by_lua_block {
                ngx.shared.revocation_test:set("refresh_store_fails", ngx.var.arg_calls)
                ngx.say("those calls of the refresh store now fail")
            }
        }

        location /rotation-state {
            content_by_lua_block {
                local state = ngx.shared.revocation_test
                ngx.say(test_globals.cjson.encode({
                  calls = state:get("rotation_calls") or 0,
                  concurrent = state:get("rotation_concurrent") or false,
                  family_revoked = state:get("rotation_family_revoked") or false,
                  current = "r" .. (state:get("rotation_current") or 0),
                }))
            }
        }

        location /revocation-has {
            content_by_lua_block {
                ngx.say(ngx.shared.revocation_test:get(ngx.var.arg_key) and "yes" or "no")
            }
        }

        location /fail-revocation-reads {
            content_by_lua_block {
                -- not another location, as the debug log of the request names its neighbours
                local fails = ngx.var.arg_what == "adds" and "fail_adds" or "fail_reads"
                ngx.shared.revocation_test:set(fails, true)
                ngx.say("revocation store ", ngx.var.arg_what or "reads", " now fail")
            }
        }

        location /revocation {
            content_by_lua_block {
                ngx.req.read_body()
                ngx.log(ngx.ERR, "Received revocation request: " .. ngx.req.get_body_data())
                local auth = ngx.req.get_headers()["Authorization"]
                ngx.log(ngx.ERR, "revocation authorization header: " .. (auth and auth or ""))
                local cookie = ngx.req.get_headers()["Cookie"]
                if not cookie then
                  ngx.log(ngx.ERR, "no cookie in introspection call")
                end
                ngx.header.content_type = 'application/json;charset=UTF-8'
                test_globals.delay(REVOCATION_DELAY_RESPONSE)
                ngx.status = 200
                ngx.say('INVALID JSON.')
            }
        }
    }
}
]]

-- URL escapes s and doubles the percent signs so the result can be
-- used as a pattern
function test_support.urlescape_for_regex(s)
  return url.escape(s):gsub("%%", "%%%%"):gsub("%%%%2e", "%%%.")
end

local function merge(t1, t2)
  for k, v in pairs(t2) do
    if (type(v) == "table") and (type(t1[k] or false) == "table") then
      merge(t1[k], t2[k])
    elseif type(v) == "table" then
      t1[k] = {}
      merge(t1[k], v)
    else
      t1[k] = v
    end
  end
  return t1
end

local DEFAULT_INTROSPECTION_RESPONSE = merge({active=true}, DEFAULT_ACCESS_TOKEN)

local function write_template(out, template, custom_config)
  custom_config = custom_config or {}
  local oidc_config = merge(merge({}, DEFAULT_OIDC_CONFIG), custom_config["oidc_opts"] or {})
  local id_token = merge(merge({}, DEFAULT_ID_TOKEN), custom_config["id_token"] or {})
  local refresh_id_token = merge({}, id_token)
  local verify_opts = merge(merge({}, DEFAULT_VERIFY_OPTS), custom_config["verify_opts"] or {})
  local access_token = merge(merge({}, DEFAULT_ACCESS_TOKEN), custom_config["access_token"] or {})
  local token_header = merge(merge({}, DEFAULT_TOKEN_HEADER), custom_config["token_header"] or {})
  local userinfo = merge(merge({}, DEFAULT_ID_TOKEN), custom_config["userinfo"] or {})
  local introspection_response = merge(merge({}, DEFAULT_INTROSPECTION_RESPONSE),
                                       custom_config["introspection_response"] or {})
  local introspection_opts = merge(merge({}, DEFAULT_INTROSPECTION_OPTS),
                                   custom_config["introspection_opts"] or {})
  local token_response_expires_in = custom_config["token_response_expires_in"] or DEFAULT_TOKEN_RESPONSE_EXPIRES_IN
  local token_response_contains_refresh_token = custom_config["token_response_contains_refresh_token"]
    or DEFAULT_TOKEN_RESPONSE_CONTAINS_REFRESH_TOKEN
  local token_response_token_type = custom_config["token_response_token_type"] and
    ('"' .. custom_config["token_response_token_type"] .. '"') or "nil"
  local refreshing_token_fails = custom_config["refreshing_token_fails"] or DEFAULT_REFRESHING_TOKEN_FAILS
  local refresh_response_contains_id_token = custom_config["refresh_response_contains_id_token"] or DEFAULT_REFRESH_RESPONSE_CONTAINS_ID_TOKEN
  local access_token_opts = merge(merge({}, DEFAULT_OIDC_CONFIG), custom_config["access_token_opts"] or {})
  for _, k in ipairs(custom_config["remove_id_token_claims"] or {}) do
    id_token[k] = nil
  end
  for _, k in ipairs(custom_config["remove_refresh_id_token_claims"] or {}) do
    refresh_id_token[k] = nil
  end
  for _, k in ipairs(custom_config["remove_access_token_claims"] or {}) do
    access_token[k] = nil
  end
  for _, k in ipairs(custom_config["remove_userinfo_claims"] or {}) do
    userinfo[k] = nil
  end
  for _, k in ipairs(custom_config["remove_introspection_claims"] or {}) do
    introspection_response[k] = nil
  end
  for _, k in ipairs(custom_config["remove_oidc_config_keys"] or {}) do
    oidc_config[k] = nil
  end
  for _, k in ipairs(custom_config["remove_introspection_config_keys"] or {}) do
    introspection_opts[k] = nil
  end
  local content = template
    :gsub("WORKER_PROCESSES", tostring(custom_config["worker_processes"] or 1))
    :gsub("INTROSPECTION_SHARED_DICT_SIZE",
      custom_config["introspection_shared_dict_size"] or "1m")
    :gsub("LOG_INTROSPECTION_WORKER",
      custom_config["log_introspection_worker"] and "true" or "false")
    :gsub("OIDC_CONFIG", serpent.block(oidc_config, {comment = false }))
    :gsub("TOKEN_HEADER", serpent.block(token_header, {comment = false }))
    :gsub("JWT_SIGN_SECRET", custom_config["jwt_sign_secret"] or DEFAULT_JWT_SIGN_SECRET)
    :gsub("JWT_SIGN_WITH_RAW_HMAC", custom_config["jwt_sign_with_raw_hmac"] and "true" or "false")
    :gsub("VERIFY_OPTS", serpent.block(verify_opts, {comment = false }))
    :gsub("INTROSPECTION_RESPONSE_STATUS", tostring(custom_config["introspection_response_status"] or
      DEFAULT_INTROSPECTION_RESPONSE_STATUS))
    :gsub("INTROSPECTION_RESPONSE", serpent.block(introspection_response, {comment = false }))
    :gsub("INTROSPECTION_OPTS", serpent.block(introspection_opts, {comment = false }))
    :gsub("TOKEN_RESPONSE_EXPIRES_IN", token_response_expires_in)
    :gsub("TOKEN_RESPONSE_CONTAINS_REFRESH_TOKEN", token_response_contains_refresh_token)
    :gsub("TOKEN_RESPONSE_TOKEN_TYPE", token_response_token_type)
    :gsub("REFRESHING_TOKEN_FAILS", refreshing_token_fails)
    :gsub("TOKEN_DPOP_NONCE_CHALLENGE", custom_config["token_dpop_nonce_challenge"] or DEFAULT_TOKEN_DPOP_NONCE_CHALLENGE)
    :gsub("TOKEN_DPOP_NONCE_SUCCESS", custom_config["token_dpop_nonce_success"] and
      ('"' .. custom_config["token_dpop_nonce_success"] .. '"') or DEFAULT_TOKEN_DPOP_NONCE_SUCCESS)
    :gsub("USERINFO_DPOP_NONCE_CHALLENGE", custom_config["userinfo_dpop_nonce_challenge"] or DEFAULT_USERINFO_DPOP_NONCE_CHALLENGE)
    :gsub("REFRESH_RESPONSE_CONTAINS_ID_TOKEN", refresh_response_contains_id_token)
    :gsub("ACCESS_TOKEN_OPTS", serpent.block(access_token_opts, {comment = false }))
    :gsub("JWK_DELAY_RESPONSE", ((custom_config["delay_response"] or {}).jwk or DEFAULT_DELAY_RESPONSE))
    :gsub("REGENERATED_DELAY", ((custom_config["delay_response"] or {}).regenerated or 0))
    :gsub("TOKEN_DELAY_RESPONSE", ((custom_config["delay_response"] or {}).token or DEFAULT_DELAY_RESPONSE))
    :gsub("DISCOVERY_DELAY_RESPONSE", ((custom_config["delay_response"] or {}).discovery or DEFAULT_DELAY_RESPONSE))
    :gsub("USERINFO_DELAY_RESPONSE", ((custom_config["delay_response"] or {}).userinfo or DEFAULT_DELAY_RESPONSE))
    :gsub("INTROSPECTION_DELAY_RESPONSE", ((custom_config["delay_response"] or {}).introspection or DEFAULT_DELAY_RESPONSE))
    :gsub("REVOCATION_DELAY_RESPONSE", ((custom_config["delay_response"] or {}).revocation or DEFAULT_DELAY_RESPONSE))
    :gsub("JWK", custom_config["jwk"] or DEFAULT_JWK)
    :gsub("USERINFO", serpent.block(userinfo, {comment = false }))
    :gsub("FAKE_ACCESS_TOKEN_SIGNATURE", custom_config["fake_access_token_signature"] or DEFAULT_FAKE_ACCESS_TOKEN_SIGNATURE)
    :gsub("FAKE_ID_TOKEN_SIGNATURE", custom_config["fake_id_token_signature"] or DEFAULT_FAKE_ID_TOKEN_SIGNATURE)
    :gsub("BREAK_ID_TOKEN_SIGNATURE", custom_config["break_id_token_signature"] or DEFAULT_BREAK_ID_TOKEN_SIGNATURE)
    :gsub("NONE_ALG_ID_TOKEN_SIGNATURE", custom_config["none_alg_id_token_signature"] or DEFAULT_NONE_ALG_ID_TOKEN_SIGNATURE)
    :gsub("REFRESH_ID_TOKEN", serpent.block(refresh_id_token, {comment = false }))
    :gsub("ID_TOKEN", serpent.block(id_token, {comment = false }))
    :gsub("ACCESS_TOKEN", serpent.block(access_token, {comment = false }))
    :gsub("FIXED_NGX_NOW", custom_config["fixed_ngx_now"] or "nil")
    :gsub("FIXED_NGX_TIME", custom_config["fixed_ngx_time"] or "nil")
    :gsub("UNAUTH_ACTION", custom_config["unauth_action"] and ('"' .. custom_config["unauth_action"] .. '"') or DEFAULT_UNAUTH_ACTION)
    :gsub("SHARE_OIDC_OPTS", custom_config["share_oidc_opts"] and "true" or DEFAULT_SHARE_OIDC_OPTS)
    :gsub("REVOCATION_TEST_ENABLED", custom_config["revocation_test"] and "true" or DEFAULT_REVOCATION_TEST_ENABLED)
    :gsub("REVOCATION_FAIL_MODE", custom_config["revocation_test"] and
      ('"' .. (custom_config["revocation_test"].fail_mode or "closed") .. '"') or DEFAULT_REVOCATION_FAIL_MODE)
    :gsub("REVOCATION_SET_FAILS", custom_config["revocation_test"] and
      (custom_config["revocation_test"].set_fails and "true" or "false") or DEFAULT_REVOCATION_SET_FAILS)
    :gsub("REVOCATION_EXCHANGE_ONCE", custom_config["revocation_test"] and
      tostring(custom_config["revocation_test"].exchange_once == true) or DEFAULT_REVOCATION_EXCHANGE_ONCE)
    :gsub("REVOCATION_STALE_TTL", custom_config["revocation_test"] and
      tostring(custom_config["revocation_test"].stale_ttl or DEFAULT_REVOCATION_STALE_TTL) or DEFAULT_REVOCATION_STALE_TTL)
    :gsub("REVOCATION_ROLLING_TIMEOUT", custom_config["revocation_test"] and
      tostring(custom_config["revocation_test"].rolling_timeout) or DEFAULT_REVOCATION_ROLLING_TIMEOUT)
    :gsub("TOKEN_ROTATION", custom_config["token_rotation"] and "true" or DEFAULT_TOKEN_ROTATION)
    :gsub("USE_REFRESH_STORE", custom_config["remove_refresh_store"] and "false" or "true")
    :gsub("SHARED_REFRESH_STORE", custom_config["shared_refresh_store"] and "true" or "false")
    :gsub("REFRESH_SHARED_DICT", custom_config["no_refresh_dict"] and "" or "lua_shared_dict refresh 1m;")
    :gsub("REFRESH_KEEPS_TOKEN", custom_config["refresh_keeps_token"] and "true" or "false")
    :gsub("REVOKE_CACHE_FAILS", custom_config["revoke_cache_fails"] and "true" or "false")
    :gsub("REFRESH_PUBLISH_FAILS", custom_config["refresh_publish_fails"] and "true" or DEFAULT_REFRESH_PUBLISH_FAILS)
    :gsub("SESSION_SAVE_FAILS", custom_config["session_save_fails"] and "true" or DEFAULT_SESSION_SAVE_FAILS)
    :gsub("SESSION_START_FAILS", custom_config["session_start_fails"] and "true" or DEFAULT_SESSION_START_FAILS)
  out:write(content)
end

-- the configuration of the first instance with another port and directory; the OP and the
-- refresh store stay those of the first instance
local function start_second_instance()
  assert(os.execute("rm -rf /tmp/server2 && mkdir -p /tmp/server2/conf /tmp/server2/logs"),
         "failed to create the second server dir")
  for _, name in ipairs({ "test_globals.lua", "nginx.conf" }) do
    local content = test_support.load("/tmp/server/conf/" .. name)
      :gsub("/tmp/server/", "/tmp/server2/")
      :gsub("listen( +)127%.0%.0%.1:80;", "listen%1127.0.0.1:81;")
    local out = assert(io.open("/tmp/server2/conf/" .. name, "w"))
    out:write(content)
    assert(out:close())
  end
  assert(os.execute("openresty -c /tmp/server2/conf/nginx.conf > /dev/null"), "failed to start the second nginx")
end

-- starts a server instance with some customizations of the configuration.
-- expects custom_config to be a table with:
-- - oidc_opts is a table containing options that are accepted by oidc.authenticate
-- - share_oidc_opts reuses a single oidc_opts table across requests (modeling a
--   deployment that defines opts once at module/init scope) rather than rebuilding
--   it per request; defaults to false
-- - remove_oidc_config_keys is an array of keys to remove from the oidc configuration
-- - id_token is a table containing id_token claims
-- - remove_id_token_claims is an array of claims to remove from the id_token
-- - verify_opts is a table containing options that are accepted by oidc.bearer_jwt_verify
-- - jwt_signature_alg algorithm to use for signing JWTs
-- - jwt_sign_secret the secret to use when signing JWTs
-- - jwt_sign_with_raw_hmac builds an HS256 attack fixture using raw HMAC
-- - access_token is a table containing claims for the access token provided by /jwt
-- - token_header is a table containing claims for the header used by /jwt
--   as well as the id token
-- - remove_access_token_claims is an array of claims to remove from the access_token
-- - jwk the JWK keystore to provide
-- - userinfo is a table containing claims returned by the userinfo endpoint
-- - remove_userinfo_claims is an array of claims to remove from the userinfo response
-- - introspection_response is a table containing claims returned by
--   the introspection endpoint
-- - remove_introspection_claims is an array of claims to remove from the introspection response
-- - introspection_opts is a table containing options that are accepted by oidc.introspect
-- - remove_introspection_config_keys is an array of claims to remove from the introspection
--   configuration
-- - token_response_expires_in value for the expires_in claim of the token response
-- - token_response_contains_refresh_token whether to include a
--   refresh token with the token response (a boolean in quotes, i.e. "true" or "false")
-- - access_token_opts is a table containing options that are accepted by oidc.access_token
-- - delay_response is a table specifying a delay for the response of various endpoint in ms
--   { jwk = 1, token = 1, discovery = 1, userinfo = 1, introspection = 1, revocation = 1,
--   regenerated = 1}; regenerated delays the on_regenerated handler of the session
-- - worker_processes configures the number of nginx workers; defaults to 1
-- - introspection_shared_dict_size configures the introspection shared dictionary size;
--   defaults to 1m
-- - log_introspection_worker logs the worker handling each /introspect request
-- - refreshing_token_fails whether to grant an access token via the refresh token grant
-- - fake_access_token_signature whether to fake a JWT signature with unknown algorithm for the
--   JWT returned by /jwt
-- - fake_id_token_signature whether to fake a JWT signature with unknown algorithm for the
--   id_token
-- - unauth_action value to pass as unauth_action parameter to authenticate
-- - break_id_token_signature whether to create an id token with an invalid signature
-- - none_alg_id_token_signature whether to use the "none" alg when signing the id token
-- - token_rotation makes the token endpoint rotate the refresh token and detect its reuse; see
--   test_support.rotation_state
-- - no_refresh_dict does not declare the shared dictionary `refresh`
-- - shared_refresh_store starts a second instance on port 81, with its own shared dictionaries,
--   and gives both of them a refresh store that they share, instead of the shared dictionary
-- - remove_refresh_store does not use that store, so that each instance has its own dictionary
-- - refresh_keeps_token whether a refresh keeps the refresh token of the session
-- - refresh_publish_fails makes the shared dictionary `refresh` fail to store the tokens of a
--   refresh
-- - revoke_cache_fails makes it fail to keep only the tokens that a logout revokes
-- - session_save_fails makes the saves of the sessions fail once test_support.fail_session_saves
--   has been called
-- - session_start_fails makes the start of the session fail
-- - revocation_test is a table that gives the sessions a stub revocation storage, with the keys
--   fail_mode, exchange_once, stale_ttl, rolling_timeout and set_fails
function test_support.start_server(custom_config)
  assert(os.execute("rm -rf /tmp/server"), "failed to remove old server dir")
  os.remove("/tmp/token-dpop-nonce-challenged")
  os.remove("/tmp/userinfo-dpop-nonce-challenged")
  assert(os.execute("mkdir -p /tmp/server/conf"), "failed to create server dir")
  assert(os.execute("mkdir -p /tmp/server/logs"), "failed to create log dir")
  local out = assert(io.open("/tmp/server/conf/test_globals.lua", "w"))
  write_template(out, DEFAULT_INIT_TEMPLATE, custom_config)
  assert(out:close())
  out = assert(io.open("/tmp/server/conf/nginx.conf", "w"))
  write_template(out, DEFAULT_CONFIG_TEMPLATE, custom_config)
  assert(out:close())
  assert(os.execute("openresty -c /tmp/server/conf/nginx.conf > /dev/null"), "failed to start nginx")
  if custom_config and custom_config["shared_refresh_store"] then
    start_second_instance()
  end
end

local function kill(pid, signal)
  if not signal then
    signal = ""
  else
    signal = "-" .. signal .. " "
  end
  return os.execute("/bin/sh -c '/bin/kill " .. signal .. pid .. "' 2>/dev/null")
end

local function is_running(pid)
  return kill(pid, 0)
end

-- makes every later read of the revocation test store fail
function test_support.fail_revocation_reads()
  http.request("http://127.0.0.1/fail-revocation-reads")
end

-- makes every later save of a session fail; needs `session_save_fails`
function test_support.fail_session_saves()
  http.request("http://127.0.0.1/fail-session-saves")
end

-- requests the path n times at once with the cookie; returns the status of each
-- response and the cookie it set, if any
-- the name and value of the cookie that one of the results of parallel or race has set
function test_support.saved_cookie(results)
  for _, result in ipairs(results) do
    if result.cookie then
      local cookie = type(result.cookie) == "table" and result.cookie[1] or result.cookie
      return cookie:match("^[^;]+")
    end
  end
end

function test_support.cjson_decode(text)
  return require("cjson").decode(text)
end

function test_support.parallel(path, cookie, n)
  local body = {}
  http.request({
    url = "http://127.0.0.1/parallel?n=" .. n .. "&path=" .. url.escape(path),
    headers = { cookie = cookie },
    sink = require("ltn12").sink.table(body),
  })
  return require("cjson").decode(table.concat(body))
end

-- requests the first path, and the second one after delay milliseconds, with the cookie;
-- returns the status of each response and the cookie it set, if any. A path that starts with
-- ":81" is requested from the second instance
function test_support.race(first, second, delay, cookie)
  local body = {}
  http.request({
    url = "http://127.0.0.1/race?delay=" .. delay .. "&first=" .. url.escape(first) ..
          "&second=" .. url.escape(second),
    headers = { cookie = cookie },
    sink = require("ltn12").sink.table(body),
  })
  return require("cjson").decode(table.concat(body))
end

-- the state of the token endpoint started with `token_rotation`
function test_support.rotation_state()
  local body = http.request("http://127.0.0.1/rotation-state")
  return require("cjson").decode(body)
end

-- makes every later add to the revocation test store fail
function test_support.fail_revocation_adds()
  http.request("http://127.0.0.1/fail-revocation-reads?what=adds")
end

-- makes the later calls of the shared refresh store fail whose "<method>:<key>" matches the
-- pattern; needs `shared_refresh_store`
function test_support.fail_refresh_store(pattern)
  http.request("http://127.0.0.1/fail-refresh-store?calls=" .. pattern)
end

local function stop(dir)
  local pid = test_support.load(dir .. "/logs/nginx.pid")
  local sleep = 0.1
  for a = 1, 5
  do
    if is_running(pid) then
      kill(pid)
      os.execute("sleep " .. sleep)
      sleep = sleep * 2
    else
      break
    end
  end
  if is_running(pid) then
     print("forcing nginx to stop")
     kill(pid, 9)
     os.execute("sleep 0.5")
  end
end

-- tries hard to stop the server started by test_support.start_server
function test_support.stop_server()
  local second = io.open("/tmp/server2/logs/nginx.pid", "r")
  if second then
    second:close()
    stop("/tmp/server2")
    os.execute("rm -rf /tmp/server2")
  end
  stop("/tmp/server")
end

-- grabs a URI parameter value out of the location header of a response
function test_support.grab(headers, param)
  return string.match(headers.location, ".*" .. param .. "=([^&]+).*")
end

-- makes the nonce used with the authorization request available to
-- the token endpoint mock
function test_support.register_nonce(headers)
  local nonce = test_support.grab(headers, 'nonce')
  local nonce_file = assert(io.open("/tmp/nonce", "w"))
  nonce_file:write(nonce)
  assert(nonce_file:close())
end

-- returns a Cookie header value based on all cookies requested via
-- Set-Cookie inside headers
function test_support.extract_cookies(headers)
   local h = headers or {}
   local pair = h["set-cookie"] or ''
   local semi = pair:find(";")
   if semi then
      pair = pair:sub(1, semi - 1)
   end
   return pair
end

-- performs the full authorization grant flow
-- returns the state parameter, the http status of the code response
-- and the cookies set by the last response
function test_support.login()
  local _, _, headers = http.request({
    url = "http://127.0.0.1/default/t",
    redirect = false
  })
  local state = test_support.grab(headers, 'state')
  test_support.register_nonce(headers)
  _, status, redir_h = http.request({
        url = "http://127.0.0.1/default/redirect_uri?code=foo&state=" .. state,
        headers = { cookie = test_support.extract_cookies(headers) },
        redirect = false
  })
  return state, status, test_support.extract_cookies(redir_h)
end

local a = require 'luassert'
local say = require("say")

local function error_log_contains(state, args)
  local case_insensitive = args[2] and true or false
  local log = test_support.load("/tmp/server/logs/error.log")
  if case_insensitive then
    return log:lower():find(args[1]:lower()) and true or false
  else
    return log:find(args[1]) and true or false
  end
end

say:set("assertion.error_log_contains.positive", "Expected error log to contain: %s")
say:set("assertion.error_log_contains.negative", "Expected error log not to contain: %s")
a:register("assertion", "error_log_contains", error_log_contains,
           "assertion.error_log_contains.positive",
           "assertion.error_log_contains.negative")

return test_support
