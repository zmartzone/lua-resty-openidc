--[[
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.

***************************************************************************
Copyright (C) 2017-2023 ZmartZone Holding B.V.
Copyright (C) 2015-2017 Ping Identity Corporation
All rights reserved.

DISCLAIMER OF WARRANTIES:

THE SOFTWARE PROVIDED HEREUNDER IS PROVIDED ON AN "AS IS" BASIS, WITHOUT
ANY WARRANTIES OR REPRESENTATIONS EXPRESS, IMPLIED OR STATUTORY; INCLUDING,
WITHOUT LIMITATION, WARRANTIES OF QUALITY, PERFORMANCE, NONINFRINGEMENT,
MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.  NOR ARE THERE ANY
WARRANTIES CREATED BY A COURSE OR DEALING, COURSE OF PERFORMANCE OR TRADE
USAGE.  FURTHERMORE, THERE ARE NO WARRANTIES THAT THE SOFTWARE WILL MEET
YOUR NEEDS OR BE FREE FROM ERRORS, OR THAT THE OPERATION OF THE SOFTWARE
WILL BE UNINTERRUPTED.  IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

@Author: Hans Zandbelt - hans.zandbelt@zmartzone.eu
--]]

local require = require
local cjson = require("cjson")
local cjson_s = require("cjson.safe")
local http = require("resty.http")
local r_session = require("resty.session")
local string = string
local table = table
local ipairs = ipairs
local pairs = pairs
local type = type
local ngx = ngx
local b64 = ngx.encode_base64
local b64url = require("ngx.base64").encode_base64url
local unb64url = require("ngx.base64").decode_base64url

local log = ngx.log
local DEBUG = ngx.DEBUG
local ERROR = ngx.ERR
local WARN = ngx.WARN

local has_logged_legacy_introspection_body_auth_warning = false

local function token_auth_method_precondition(method, required_field)
  return function(opts)
    if not opts[required_field] then
      log(DEBUG, "Can't use " .. method .. " without opts." .. required_field)
      return false
    end
    return true
  end
end

local supported_token_auth_methods = {
  client_secret_basic = true,
  client_secret_post = true,
  private_key_jwt = token_auth_method_precondition('private_key_jwt', 'client_rsa_private_key'),
  client_secret_jwt = token_auth_method_precondition('client_secret_jwt', 'client_secret')
}

local function can_use_token_auth_method(method, opts)
  local supported = supported_token_auth_methods[method]
  return supported and (type(supported) ~= 'function' or supported(opts))
end

local openidc = {
  _VERSION = "1.9.5"
}

local supported_dpop_signing_algs = {
  ES256 = true,
  RS256 = true,
  PS256 = true
}

local function openidc_unsupported_dpop_signing_alg_error(alg)
  return "configured value for dpop_signing_alg (" .. alg .. ") is not supported"
end

local function openidc_supported_discovery_value(values, value)
  if values == nil then
    return true
  end
  for _, supported in ipairs(values) do
    if supported == value then
      return true
    end
  end
  return false
end

local function openidc_random_jti()
  local resty_random = require("resty.random")
  return b64url(resty_random.bytes(32))
end

local function openidc_sha256(value)
  local sha256 = require("resty.sha256")
  local digest = sha256:new()
  digest:update(value)
  return digest:final()
end

local function openidc_dpop_public_jwk_private_field(jwk)
  for _, field in ipairs({ "d", "p", "q", "dp", "dq", "qi", "oth", "k" }) do
    if jwk[field] ~= nil then
      return field
    end
  end
  return nil
end

local function openidc_validate_dpop_public_jwk(jwk)
  if jwk == nil then
    return "Can't use DPoP without opts.dpop_public_jwk"
  end

  if type(jwk) ~= "table" then
    return "opts.dpop_public_jwk must be a table"
  end

  local private_field = openidc_dpop_public_jwk_private_field(jwk)
  if private_field then
    return "opts.dpop_public_jwk must not contain private key field '" .. private_field .. "'"
  end

  return nil
end

local function openidc_json_member(name, value)
  return cjson.encode(name) .. ":" .. cjson.encode(value)
end

local function openidc_dpop_jwk_thumbprint(jwk)
  local err = openidc_validate_dpop_public_jwk(jwk)
  if err then
    return nil, err
  end

  local json
  if jwk.kty == "EC" then
    if not (jwk.crv and jwk.x and jwk.y) then
      return nil, "opts.dpop_public_jwk with kty 'EC' must contain crv, x, and y"
    end
    json = "{" .. table.concat({
      openidc_json_member("crv", jwk.crv),
      openidc_json_member("kty", jwk.kty),
      openidc_json_member("x", jwk.x),
      openidc_json_member("y", jwk.y),
    }, ",") .. "}"
  elseif jwk.kty == "RSA" then
    if not (jwk.e and jwk.n) then
      return nil, "opts.dpop_public_jwk with kty 'RSA' must contain e and n"
    end
    json = "{" .. table.concat({
      openidc_json_member("e", jwk.e),
      openidc_json_member("kty", jwk.kty),
      openidc_json_member("n", jwk.n),
    }, ",") .. "}"
  else
    return nil, "opts.dpop_public_jwk kty '" .. tostring(jwk.kty) .. "' is not supported"
  end

  return b64url(openidc_sha256(json))
end

local function openidc_dpop_htu(uri)
  return uri and uri:gsub("[#?].*$", "")
end

local function openidc_dpop_signing_params(pkey, alg)
  if alg == "ES256" then
    return nil, { ecdsa_use_raw = true }
  end
  if alg == "RS256" then
    return pkey.PADDINGS.RSA_PKCS1_PADDING
  end
  if alg == "PS256" then
    return pkey.PADDINGS.RSA_PKCS1_PSS_PADDING, { "rsa_pss_saltlen:digest", "rsa_mgf1_md:sha256" }
  end
  return nil, nil, openidc_unsupported_dpop_signing_alg_error(alg)
end

local function openidc_dpop_sign(private_key, header, payload, alg)
  local signing_input = b64url(cjson.encode(header)) .. "." .. b64url(cjson.encode(payload))
  local pkey = require("resty.openssl.pkey")
  local key, err = pkey.new(private_key)
  if err then
    return nil, "unable to load DPoP private key: " .. err
  end

  local padding, opts, unsupported_err = openidc_dpop_signing_params(pkey, alg)
  if unsupported_err then
    return nil, unsupported_err
  end

  local signature
  signature, err = key:sign(signing_input, "sha256", padding, opts)
  if err then
    return nil, "unable to sign DPoP proof: " .. err
  end

  return signing_input .. "." .. b64url(signature)
end

local function openidc_dpop_proof(opts, htm, htu, access_token, nonce)
  if not opts.use_dpop then
    return nil
  end

  if not opts.dpop_private_key then
    return nil, "Can't use DPoP without opts.dpop_private_key"
  end

  if not opts.dpop_public_jwk then
    return nil, "Can't use DPoP without opts.dpop_public_jwk"
  end
  local public_jwk_err = openidc_validate_dpop_public_jwk(opts.dpop_public_jwk)
  if public_jwk_err then
    return nil, public_jwk_err
  end

  local alg = opts.dpop_signing_alg or "ES256"
  if not supported_dpop_signing_algs[alg] then
    return nil, openidc_unsupported_dpop_signing_alg_error(alg)
  end
  if opts.discovery and not openidc_supported_discovery_value(opts.discovery.dpop_signing_alg_values_supported, alg) then
    return nil, "configured value for dpop_signing_alg (" .. alg .. ") NOT found in dpop_signing_alg_values_supported in metadata"
  end

  local payload = {
    jti = openidc_random_jti(),
    htm = htm,
    htu = openidc_dpop_htu(htu),
    iat = ngx.time(),
  }

  if access_token then
    payload.ath = b64url(openidc_sha256(access_token))
  end

  nonce = nonce or opts.dpop_nonce
  if nonce then
    payload.nonce = nonce
  end

  local header = {
    typ = "dpop+jwt",
    alg = alg,
    jwk = opts.dpop_public_jwk,
  }

  return openidc_dpop_sign(opts.dpop_private_key, header, payload, alg)
end
openidc.__index = openidc

local function store_in_session(opts, feature)
  -- We don't have a whitelist of features to enable
  if not opts.session_contents then
    return true
  end

  return opts.session_contents[feature]
end

local function is_session(o)
  return o ~= nil and o.save and type(o.save) == "function"
end

local function is_session_present(session)
  return session ~= nil and next(session:get_data()) ~= nil
end

-- messages of lua-resty-session when the revocation store is unavailable
local revocation_store_errors = {
  "unable to check session revocation",
  "unable to mark session revoked",
  "unable to check session exchange",
  "unable to claim session exchange",
  "unable to read session exchange",
}

local function is_revocation_store_error(err)
  for _, message in ipairs(revocation_store_errors) do
    if err:find(message, 1, true) then
      return true
    end
  end
  return false
end

-- start a session, or only open it; propagate closed-mode revocation store failures
local function openidc_start_session(session_opts, open_only)
  local session, err
  if open_only then
    session, err = r_session.open(session_opts)
  else
    session, err = r_session.start(session_opts)
  end
  if not session then
    log(ERROR, "Error starting session: " .. (err or "unknown error"))
    return nil, err
  end

  -- an exchanged cookie that is used again after stale_ttl is rejected
  if session:is_reused() then
    log(WARN, "an exchanged session was used again")
  end

  -- in closed mode an unavailable revocation store fails the session
  if err and session.revocation_fail_mode == "closed" and is_revocation_store_error(err) then
    log(ERROR, "Error starting session: " .. err)
    return session, err
  end

  return session, nil
end

-- destroy an open or stale session; propagate destroy() failures
local function openidc_destroy_session(session)
  if session and (session.state == "open" or session.state == "stale")
      and is_session_present(session) then
    local ok, err = session:destroy()
    if not ok then
      log(ERROR, "failed to destroy session: " .. err)
      return err
    end
  end
end

-- set value in server-wide cache if available
local function openidc_cache_set(type, key, value, exp)
  local dict = ngx.shared[type]
  if dict and (exp > 0) then
    local success, err, forcible = dict:set(key, value, exp)
    log(DEBUG, "cache set: success=", success, " err=", err, " forcible=", forcible)
  end
end

-- retrieve value from server-wide cache if available
local function openidc_cache_get(type, key)
  local dict = ngx.shared[type]
  local value
  if dict then
    value = dict:get(key)
    if value then log(DEBUG, "cache hit: type=", type, " key=", key) end
  end
  return value
end

-- invalidate values of server-wide cache
local function openidc_cache_invalidate(type)
  local dict = ngx.shared[type]
  if dict then
    log(DEBUG, "flushing cache for " .. type)
    dict.flush_all(dict)
    local nbr = dict.flush_expired(dict)
  end
end

-- invalidate all server-wide caches
function openidc.invalidate_caches()
  openidc_cache_invalidate("discovery")
  openidc_cache_invalidate("jwks")
  openidc_cache_invalidate("introspection")
  openidc_cache_invalidate("jwt_verification")
end

-- validate the contents of and id_token
local function openidc_validate_id_token(opts, id_token, nonce)

  -- check issuer
  if opts.discovery.issuer ~= id_token.iss then
    log(ERROR, "issuer \"", id_token.iss, "\" in id_token is not equal to the issuer from the discovery document \"", opts.discovery.issuer, "\"")
    return false
  end

  -- check sub
  if not id_token.sub then
    log(ERROR, "no \"sub\" claim found in id_token")
    return false
  end

  -- check nonce
  if nonce and nonce ~= id_token.nonce then
    log(ERROR, "nonce \"", id_token.nonce, "\" in id_token is not equal to the nonce that was sent in the request \"", nonce, "\"")
    return false
  end

  -- check issued-at timestamp
  if not id_token.iat then
    log(ERROR, "no \"iat\" claim found in id_token")
    return false
  end

  local slack = opts.iat_slack and opts.iat_slack or 120
  if id_token.iat > (ngx.time() + slack) then
    log(ERROR, "id_token not yet valid: id_token.iat=", id_token.iat, ", ngx.time()=", ngx.time(), ", slack=", slack)
    return false
  end

  -- check expiry timestamp
  if not id_token.exp then
    log(ERROR, "no \"exp\" claim found in id_token")
    return false
  end

  if (id_token.exp + slack) < ngx.time() then
    log(ERROR, "token expired: id_token.exp=", id_token.exp, ", ngx.time()=", ngx.time())
    return false
  end

  -- check audience (array or string)
  if not id_token.aud then
    log(ERROR, "no \"aud\" claim found in id_token")
    return false
  end

  if (type(id_token.aud) == "table") then
    for _, value in pairs(id_token.aud) do
      if value == opts.client_id then
        return true
      end
    end
    log(ERROR, "no match found token audience array: client_id=", opts.client_id)
    return false
  elseif (type(id_token.aud) == "string") then
    if id_token.aud ~= opts.client_id then
      log(ERROR, "token audience does not match: id_token.aud=", id_token.aud, ", client_id=", opts.client_id)
      return false
    end
  else
    log(ERROR, "invalid token audience type: ", type(id_token.aud))
    return false
  end
  return true
end

local function get_first(table_or_string)
  local res = table_or_string
  if table_or_string and type(table_or_string) == 'table' then
    res = table_or_string[1]
  end
  return res
end

local function get_first_header(headers, header_name)
  local header = headers[header_name]
  if header then
    return get_first(header)
  end

  local lower_header_name = string.lower(header_name)
  for name, value in pairs(headers) do
    if string.lower(name) == lower_header_name then
      return get_first(value)
    end
  end

  return nil
end

local function get_first_header_and_strip_whitespace(headers, header_name)
  local header = get_first_header(headers, header_name)
  return header and header:gsub('%s', '')
end

local function trim(s)
  if s then
    return s:match("^%s*(.-)%s*$")
  end
  return s
end

local function get_forwarded_parameter(headers, param_name)
  local forwarded = get_first_header(headers, 'Forwarded')
  local params = {}
  if forwarded then
    local function parse_parameter(pv)
      local name, value = pv:match("^%s*([^=]+)%s*=%s*(.-)%s*$")
      if name and value then
        if value:sub(1, 1) == '"' then
          value = value:sub(2, -2)
        end
        params[name:lower()] = value
      end
    end

    -- this assumes there is no quoted comma inside the header's value
    -- which should be fine as comma is not legal inside a node name,
    -- a URI scheme or a host name. The only thing that might bite us
    -- are extensions.
    local first_part = forwarded
    local first_comma = forwarded:find("%s*,%s*")
    if first_comma then
      first_part = forwarded:sub(1, first_comma - 1)
    end
    first_part:gsub("[^;]+", parse_parameter)
  end
  return params[param_name:gsub("^%s*(.-)%s*$", "%1"):lower()]
end

local function get_scheme(headers)
  return get_forwarded_parameter(headers, 'proto')
      or get_first_header_and_strip_whitespace(headers, 'X-Forwarded-Proto')
      or ngx.var.scheme
end

local function get_host_name_from_x_header(headers)
  local header = get_first_header_and_strip_whitespace(headers, 'X-Forwarded-Host')
  return header and header:gsub('^([^,]+),?.*$', '%1')
end

local function get_host_name(headers)
  return get_forwarded_parameter(headers, 'host')
      or get_host_name_from_x_header(headers)
      or ngx.var.http_host
end

-- assemble the redirect_uri
local function openidc_get_redirect_uri(opts, session)
  local path = opts.redirect_uri_path
  if opts.redirect_uri then
    if opts.redirect_uri:sub(1, 1) == '/' then
      path = opts.redirect_uri
    else
      return opts.redirect_uri
    end
  end
  local headers = ngx.req.get_headers()
  local scheme = opts.redirect_uri_scheme or get_scheme(headers)
  local host = get_host_name(headers)
  if not host then
    -- possibly HTTP 1.0 and no Host header
    if session then session:close() end
    ngx.exit(ngx.HTTP_BAD_REQUEST)
  end
  return scheme .. "://" .. host .. path
end

local function openidc_combine_uri(uri, params)
  if params == nil or next(params) == nil then
    return uri
  end
  local sep = "?"
  if string.find(uri, "?", 1, true) then
    sep = "&"
  end
  return uri .. sep .. ngx.encode_args(params)
end

local function decorate_request(http_request_decorator, req)
  return http_request_decorator and http_request_decorator(req) or req
end

local function openidc_is_expected_response_status(response_status, expected_status)
  if type(expected_status) == "table" then
    for _, status in ipairs(expected_status) do
      if response_status == status then
        return true
      end
    end
    return false
  end

  return response_status == expected_status
end

local function openidc_s256(verifier)
  return b64url(openidc_sha256(verifier))
end

local function openidc_pushed_authorization_request(opts, params)
  local endpoint = opts.pushed_authorization_request_endpoint
      or opts.discovery.pushed_authorization_request_endpoint
  if not endpoint then
    return nil, "no pushed authorization request endpoint URI"
  end

  local auth = opts.pushed_authorization_request_endpoint_auth_method
  local auth_option = "pushed_authorization_request_endpoint_auth_method"
  if not auth then
    auth = opts.token_endpoint_auth_method
    auth_option = "token_endpoint_auth_method"
  end
  if auth and not can_use_token_auth_method(auth, opts) then
    return nil, "configured value for " .. auth_option .. " ("
        .. auth .. ") is not supported"
  end

  local json, err = openidc.call_token_endpoint(opts, endpoint, params, auth,
      "pushed authorization request", false, { 200, 201 })
  if err then
    return nil, err
  end

  if not json.request_uri then
    return nil, "pushed authorization request response did not contain a request_uri"
  end

  return json
end

local function openidc_prune_authorization_states(opts, authorization_states, current_state)
  local max_age = opts.authorization_state_expires_in or 300
  local max_number = opts.authorization_state_max_number or 10
  local now = ngx.time()

  if max_age < 0 then
    max_age = 0
  end
  if max_number < 1 then
    max_number = 1
  end

  for state, data in pairs(authorization_states) do
    if not data.created_at or now - data.created_at > max_age then
      authorization_states[state] = nil
    end
  end

  local count = 0
  for _ in pairs(authorization_states) do
    count = count + 1
  end

  while count > max_number do
    local oldest_state, oldest_at
    for state, data in pairs(authorization_states) do
      local created_at = data.created_at or 0
      if state ~= current_state and (not oldest_at or created_at < oldest_at) then
        oldest_state, oldest_at = state, created_at
      end
    end
    if not oldest_state then
      break
    end
    authorization_states[oldest_state] = nil
    count = count - 1
  end
end

-- Check both new targets and destinations saved by older sessions.
local function openidc_safe_return_url(url)
  if type(url) ~= "string" or url:find("%c") then
    return "/"
  end

  local path = url:match("^[^?#]*")
  if path:find("\\", 1, true) then
    return "/"
  end
  if path:sub(1, 1) == "/" and path:sub(2, 2) ~= "/" then
    return url
  end

  -- Preserve explicit absolute targets only for the current origin.
  local scheme, authority = path:match("^(https?)://([^/]+)")
  if scheme == ngx.var.scheme and authority and ngx.var.http_host
      and authority:lower() == ngx.var.http_host:lower() then
    return url
  end
  return "/"
end

-- send the browser of to the OP's authorization endpoint
local function openidc_authorize(opts, session, target_url, prompt)
  local resty_random = require("resty.random")
  local resty_string = require("resty.string")
  local err

  -- generate state and nonce
  local state = resty_string.to_hex(resty_random.bytes(16))
  local nonce = (opts.use_nonce == nil or opts.use_nonce)
    and resty_string.to_hex(resty_random.bytes(16))
  local code_verifier = opts.use_pkce and b64url(resty_random.bytes(32))

  -- assemble the parameters to the authentication request
  local params = {
    client_id = opts.client_id,
    response_type = "code",
    scope = opts.scope and opts.scope or "openid email profile",
    redirect_uri = openidc_get_redirect_uri(opts, session),
    state = state,
  }

  if nonce then
    params.nonce = nonce
  end

  if prompt then
    params.prompt = prompt
  end

  if opts.display then
    params.display = opts.display
  end

  if code_verifier then
    params.code_challenge_method = 'S256'
    params.code_challenge = openidc_s256(code_verifier)
  end

  if opts.response_mode then
    params.response_mode = opts.response_mode
  end

  -- merge any provided extra parameters
  if opts.authorization_params then
    for k, v in pairs(opts.authorization_params) do params[k] = v end
  end

  if opts.use_dpop then
    local dpop_jkt
    dpop_jkt, err = openidc_dpop_jwk_thumbprint(opts.dpop_public_jwk)
    if err then
      return err
    end
    params.dpop_jkt = dpop_jkt
  end

  target_url = openidc_safe_return_url(target_url)
  local now = ngx.time()
  local authorization_states = session:get("authorization_states") or {}
  authorization_states[state] = {
    nonce = nonce,
    code_verifier = code_verifier,
    original_url = target_url,
    created_at = now
  }
  openidc_prune_authorization_states(opts, authorization_states, state)

  -- store state in the session
  session:set("authorization_states", authorization_states)
  session:set("original_url", target_url)
  session:set("state", state)
  session:set("nonce", nonce)
  session:set("code_verifier", code_verifier)
  session:set("last_authenticated", now)

  if opts.lifecycle and opts.lifecycle.on_created then
    err = opts.lifecycle.on_created(session, params)
    if err then
      log(WARN, "failed in `on_created` handler: " .. err)
      return err
    end
  end

  local res
  res, err = session:save()
  if err then
    log(WARN, "unable to save session: " .. err)
    return err
  end

  if opts.use_par then
    local par_response
    par_response, err = openidc_pushed_authorization_request(opts, params)
    if err then
      log(ERROR, "pushed authorization request failed: " .. err)
      return err
    end

    params = {
      client_id = opts.client_id,
      request_uri = par_response.request_uri
    }
  end

  -- redirect to the /authorization endpoint
  ngx.header["Cache-Control"] = "no-cache, no-store, max-age=0"
  return ngx.redirect(openidc_combine_uri(opts.discovery.authorization_endpoint, params))
end

-- parse the JSON result from a call to the OP
local function openidc_parse_json_response(response, ignore_body_on_success, expected_status)
  local ignore_body_on_success = ignore_body_on_success or false
  local expected_status = expected_status or 200

  local err
  local res

  -- check the response from the OP
  if not openidc_is_expected_response_status(response.status, expected_status) then
    err = "response indicates failure, status=" .. response.status .. ", body=" .. response.body
  else
    if ignore_body_on_success then
      return nil, nil
    end

    -- decode the response and extract the JSON object
    res = cjson_s.decode(response.body)

    if not res then
      err = "JSON decoding failed"
    end
  end

  return res, err
end

local function openidc_configure_timeouts(httpc, timeout)
  if timeout then
    if type(timeout) == "table" then
      local r, e = httpc:set_timeouts(timeout.connect or 0, timeout.send or 0, timeout.read or 0)
    else
      local r, e = httpc:set_timeout(timeout)
    end
  end
end

-- Set outgoing proxy options
local function openidc_configure_proxy(httpc, proxy_opts)
  if httpc and proxy_opts and type(proxy_opts) == "table" then
    log(DEBUG, "openidc_configure_proxy : use http proxy")
    httpc:set_proxy_options(proxy_opts)
  else
    log(DEBUG, "openidc_configure_proxy : don't use http proxy")
  end
end

local function openidc_dpop_nonce_from_response(res, accepted_statuses)
  if not res then
    return nil
  end
  for _, status in ipairs(accepted_statuses) do
    if res.status == status then
      return get_first_header(res.headers, "DPoP-Nonce") or get_first_header(res.headers, "dpop-nonce")
    end
  end
  return nil
end

-- Per-exchange DPoP nonces are kept in request-scoped storage (ngx.ctx) so
-- that an opts table shared across requests/workers is never mutated with
-- transient state. The durable, per-user token nonce still lives in the
-- session; opts.dpop_nonce remains a static, caller-provided seed.
local function openidc_get_dpop_nonce(opts, key)
  local nonces = ngx.ctx.openidc_dpop_nonces
  return (nonces and nonces[key]) or opts.dpop_nonce
end

local function openidc_set_dpop_nonce(key, nonce)
  if not nonce then
    return
  end
  local nonces = ngx.ctx.openidc_dpop_nonces
  if not nonces then
    nonces = {}
    ngx.ctx.openidc_dpop_nonces = nonces
  end
  nonces[key] = nonce
end

local function openidc_validate_dpop_token_response(json)
  if not json or not json.access_token then
    return nil
  end
  if type(json.token_type) ~= "string" or string.lower(json.token_type) ~= "dpop" then
    return "token endpoint returned an access token without token_type DPoP"
  end
  return nil
end

local function openidc_shallow_copy(source)
  local target = {}
  for k, v in pairs(source) do
    target[k] = v
  end
  return target
end

local function openidc_apply_client_auth(opts, endpoint, body, headers, auth)
  if not auth then
    return nil
  end

  if auth == "client_secret_basic" then
    if opts.client_secret then
      headers.Authorization = "Basic " .. b64(ngx.escape_uri(opts.client_id) .. ":" .. ngx.escape_uri(opts.client_secret))
    else
    -- client_secret must not be set if Windows Integrated Authentication (WIA) is used with
    -- Active Directory Federation Services (AD FS) 4.0 (or newer) on Windows Server 2016 (or newer)
      headers.Authorization = "Basic " .. b64(ngx.escape_uri(opts.client_id) .. ":")
    end
    log(DEBUG, "client_secret_basic: authorization header '" .. headers.Authorization .. "'")

  elseif auth == "client_secret_post" then
    body.client_id = opts.client_id
    if opts.client_secret then
      body.client_secret = opts.client_secret
    end
    log(DEBUG, "client_secret_post: client_id and client_secret being sent in POST body")

  elseif auth == "private_key_jwt" or auth == "client_secret_jwt" then
    local key = auth == "private_key_jwt" and opts.client_rsa_private_key or opts.client_secret
    if not key then
      return "Can't use " .. auth .. " without a key."
    end
    local alg = opts.client_jwt_assertion_alg or (auth == "private_key_jwt" and "RS256" or "HS256")
    if auth == "private_key_jwt" and alg:sub(1, 2) == "HS" then
      return "Can't use symmetric client_jwt_assertion_alg " .. alg .. " with private_key_jwt."
    end
    if auth == "client_secret_jwt" and alg:sub(1, 2) ~= "HS" then
      return "Can't use asymmetric client_jwt_assertion_alg " .. alg .. " with client_secret_jwt."
    end
    if not openidc_supported_discovery_value(opts.discovery.token_endpoint_auth_signing_alg_values_supported, alg) then
      return "configured value for client_jwt_assertion_alg (" .. alg .. ") NOT found in token_endpoint_auth_signing_alg_values_supported in metadata"
    end
    body.client_id = opts.client_id
    body.client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    local now = ngx.time()
    local assertion = {
      header = {
        typ = "JWT",
        alg = alg,
      },
      payload = {
        iss = opts.client_id,
        sub = opts.client_id,
        aud = opts.client_jwt_assertion_audience or endpoint,
        jti = openidc_random_jti(),
        exp = now + (opts.client_jwt_assertion_expires_in and opts.client_jwt_assertion_expires_in or 60),
        iat = now
      }
    }
    if auth == "private_key_jwt" then
      assertion.header.kid = opts.client_rsa_private_key_id
    end

    local r_jwt = require("resty.jwt")
    body.client_assertion = r_jwt:sign(key, assertion)
    log(DEBUG, auth .. ": client_id, client_assertion_type and client_assertion being sent in POST body")
  end

  return nil
end

-- make a call to the token endpoint
function openidc.call_token_endpoint(opts, endpoint, body, auth, endpoint_name, ignore_body_on_success, expected_status)
  local ignore_body_on_success = ignore_body_on_success or false
  local err

  local ep_name = endpoint_name or 'token'
  if not endpoint then
    return nil, 'no endpoint URI for ' .. ep_name, nil, "configuration_error"
  end

  local headers = {
    ["Content-Type"] = "application/x-www-form-urlencoded"
  }

  local pass_cookies = opts.pass_cookies
  if pass_cookies then
    if ngx.req.get_headers()["Cookie"] then
      local t = {}
      for cookie_name in string.gmatch(pass_cookies, "%S+") do
        local cookie_value = ngx.var["cookie_" .. cookie_name]
        if cookie_value then
          table.insert(t, cookie_name .. "=" .. cookie_value)
        end
      end
      headers.Cookie = table.concat(t, "; ")
    end
  end

  local function request_token_endpoint(dpop_nonce)
    local request_headers = {}
    for k, v in pairs(headers) do
      request_headers[k] = v
    end
    local request_body = openidc_shallow_copy(body)
    err = openidc_apply_client_auth(opts, endpoint, request_body, request_headers, auth)
    if err then
      return nil, err, true
    end
    if ep_name == "token" and opts.use_dpop then
      local proof
      proof, err = openidc_dpop_proof(opts, "POST", endpoint, nil,
          dpop_nonce or openidc_get_dpop_nonce(opts, "token"))
      if err then
        return nil, err, true
      end
      request_headers.DPoP = proof
      log(DEBUG, "DPoP proof header added to " .. ep_name .. " endpoint call")
    end

    log(DEBUG, "request body for " .. ep_name .. " endpoint call: ", ngx.encode_args(request_body))

    local httpc = http.new()
    openidc_configure_timeouts(httpc, opts.timeout)
    openidc_configure_proxy(httpc, opts.proxy_opts)
    return httpc:request_uri(endpoint, decorate_request(opts.http_request_decorator, {
      method = "POST",
      body = ngx.encode_args(request_body),
      headers = request_headers,
      ssl_verify = (opts.ssl_verify ~= "no"),
      keepalive = (opts.keepalive ~= "no")
    }))
  end

  local res
  local proof_err
  res, err, proof_err = request_token_endpoint()
  if proof_err then
    return nil, err, nil, "configuration_error"
  end
  if not res then
    err = "accessing " .. ep_name .. " endpoint (" .. endpoint .. ") failed: " .. err
    log(ERROR, err)
    return nil, err, nil, "endpoint_unavailable"
  end

  local dpop_nonce = ep_name == "token" and opts.use_dpop and openidc_dpop_nonce_from_response(res, { 400, 401 })
  if dpop_nonce then
    openidc_set_dpop_nonce("token", dpop_nonce)
    log(DEBUG, "retrying " .. ep_name .. " endpoint call with DPoP nonce")
    res, err, proof_err = request_token_endpoint(dpop_nonce)
    if proof_err then
      return nil, err, nil, "configuration_error"
    end
    if not res then
      err = "accessing " .. ep_name .. " endpoint (" .. endpoint .. ") failed: " .. err
      log(ERROR, err)
      return nil, err, nil, "endpoint_unavailable"
    end
  end

  local next_dpop_nonce = ep_name == "token" and opts.use_dpop and openidc_dpop_nonce_from_response(res, { 200 })
  if next_dpop_nonce then
    openidc_set_dpop_nonce("token", next_dpop_nonce)
  end
  local response_dpop_nonce = next_dpop_nonce or dpop_nonce

  log(DEBUG, ep_name .. " endpoint response: ", res.body)

  local json
  json, err = openidc_parse_json_response(res, ignore_body_on_success, expected_status)
  if err then
    local successful_status = openidc_is_expected_response_status(
      res.status, expected_status or 200)
    local failure_kind = successful_status and
      "invalid_response" or "endpoint_unavailable"
    return nil, err, res.status, failure_kind
  end
  if ep_name == "token" and opts.use_dpop then
    err = openidc_validate_dpop_token_response(json)
    if err then
      return nil, err, res.status, "invalid_response"
    end
    if response_dpop_nonce then
      json._dpop_nonce = response_dpop_nonce
    end
  end
  return json, nil, res.status
end

-- computes access_token expires_in value (in seconds)
local function openidc_access_token_expires_in(opts, expires_in)
  return (expires_in or opts.access_token_expires_in or 3600) - 1 - (opts.access_token_expires_leeway or 0)
end

local function openidc_load_jwt_none_alg(enc_hdr, enc_payload)
  local header = cjson_s.decode(unb64url(enc_hdr))
  local payload = cjson_s.decode(unb64url(enc_payload))
  if header and payload and header.alg == "none" then
    return {
      raw_header = enc_hdr,
      raw_payload = enc_payload,
      header = header,
      payload = payload,
      signature = ''
    }
  end
  return nil
end

-- get the Discovery metadata from the specified URL
local function openidc_discover(url, ssl_verify, keepalive, timeout, exptime, proxy_opts, http_request_decorator)
  log(DEBUG, "openidc_discover: URL is: " .. url)

  local json, err
  local v = openidc_cache_get("discovery", url)
  if not v then

    log(DEBUG, "discovery data not in cache, making call to discovery endpoint")
    -- make the call to the discovery endpoint
    local httpc = http.new()
    openidc_configure_timeouts(httpc, timeout)
    openidc_configure_proxy(httpc, proxy_opts)
    local res, error = httpc:request_uri(url, decorate_request(http_request_decorator, {
      ssl_verify = (ssl_verify ~= "no"),
      keepalive = (keepalive ~= "no")
    }))
    if not res then
      err = "accessing discovery url (" .. url .. ") failed: " .. error
      log(ERROR, err)
    else
      log(DEBUG, "response data: " .. res.body)
      json, err = openidc_parse_json_response(res)
      if json then
        openidc_cache_set("discovery", url, cjson.encode(json), exptime or 24 * 60 * 60)
      else
        err = "could not decode JSON from Discovery data" .. (err and (": " .. err) or '')
        log(ERROR, err)
      end
    end

  else
    json = cjson.decode(v)
  end

  return json, err
end

-- turn a discovery url set in the opts dictionary into the discovered information
local function openidc_ensure_discovered_data(opts)
  local err
  if type(opts.discovery) == "string" then
    local discovery
    discovery, err = openidc_discover(opts.discovery, opts.ssl_verify, opts.keepalive, opts.timeout, opts.discovery_expires_in, opts.proxy_opts,
                                      opts.http_request_decorator)
    if not err then
      opts.discovery = discovery
    end
  end
  return err
end

-- make a call to the userinfo endpoint
function openidc.call_userinfo_endpoint(opts, access_token)
  local err = openidc_ensure_discovered_data(opts)
  if err then
    return nil, err
  end
  if not (opts and opts.discovery and opts.discovery.userinfo_endpoint) then
    log(DEBUG, "no userinfo endpoint supplied")
    return nil, nil
  end

  local function userinfo_headers(dpop_nonce)
    if not opts.use_dpop then
      return {
        ["Authorization"] = "Bearer " .. access_token,
      }
    end

    local proof, proof_err = openidc_dpop_proof(opts, "GET", opts.discovery.userinfo_endpoint, access_token,
        dpop_nonce or openidc_get_dpop_nonce(opts, "userinfo"))
    if proof_err then
      return nil, proof_err
    end
    return {
      ["Authorization"] = "DPoP " .. access_token,
      ["DPoP"] = proof,
    }
  end

  local headers, headers_err = userinfo_headers()
  if headers_err then
    return nil, headers_err
  end
  log(DEBUG, "authorization header '" .. headers.Authorization .. "'")
  if headers.DPoP then
    log(DEBUG, "DPoP proof header added to userinfo endpoint call")
  end

  local function request_userinfo(request_headers)
    local httpc = http.new()
    openidc_configure_timeouts(httpc, opts.timeout)
    openidc_configure_proxy(httpc, opts.proxy_opts)
    return httpc:request_uri(opts.discovery.userinfo_endpoint,
                             decorate_request(opts.http_request_decorator, {
      headers = request_headers,
      ssl_verify = (opts.ssl_verify ~= "no"),
      keepalive = (opts.keepalive ~= "no")
    }))
  end

  local res, err = request_userinfo(headers)
  if not res then
    err = "accessing (" .. opts.discovery.userinfo_endpoint .. ") failed: " .. err
    return nil, err
  end

  local dpop_nonce = opts.use_dpop and openidc_dpop_nonce_from_response(res, { 401 })
  if dpop_nonce then
    openidc_set_dpop_nonce("userinfo", dpop_nonce)
    log(DEBUG, "retrying userinfo endpoint call with DPoP nonce")
    headers, headers_err = userinfo_headers(dpop_nonce)
    if headers_err then
      return nil, headers_err
    end
    log(DEBUG, "authorization header '" .. headers.Authorization .. "'")
    log(DEBUG, "DPoP proof header added to userinfo endpoint call")
    res, err = request_userinfo(headers)
    if not res then
      err = "accessing (" .. opts.discovery.userinfo_endpoint .. ") failed: " .. err
      return nil, err
    end
  end

  log(DEBUG, "userinfo response: ", res.body)

  -- handle if the response type is a jwt/signed payload
  local responseType = string.lower(res.headers["Content-Type"])
  if string.find(responseType, "application/jwt") then
    local json, err = openidc.jwt_verify(res.body, opts)
    if err then
      err = "userinfo jwt could not be verified: " .. err
      return nil, err
    end
    return json
  end

  -- parse the response from the user info endpoint
  return openidc_parse_json_response(res)
end

-- get the token endpoint authentication method
local function openidc_get_token_auth_method(opts)

  if opts.token_endpoint_auth_method ~= nil and not can_use_token_auth_method(opts.token_endpoint_auth_method, opts) then
    log(ERROR, "configured value for token_endpoint_auth_method (" .. opts.token_endpoint_auth_method .. ") is not supported, ignoring it")
    opts.token_endpoint_auth_method = nil
  end

  local result
  if opts.discovery.token_endpoint_auth_methods_supported ~= nil then
    -- if set check to make sure the discovery data includes the selected client auth method
    if opts.token_endpoint_auth_method ~= nil then
      for index, value in ipairs(opts.discovery.token_endpoint_auth_methods_supported) do
        log(DEBUG, index .. " => " .. value)
        if value == opts.token_endpoint_auth_method then
          log(DEBUG, "configured value for token_endpoint_auth_method (" .. opts.token_endpoint_auth_method .. ") found in token_endpoint_auth_methods_supported in metadata")
          result = opts.token_endpoint_auth_method
          break
        end
      end
      if result == nil then
        log(ERROR, "configured value for token_endpoint_auth_method (" .. opts.token_endpoint_auth_method .. ") NOT found in token_endpoint_auth_methods_supported in metadata")
        return nil
      end
    else
      for index, value in ipairs(opts.discovery.token_endpoint_auth_methods_supported) do
        log(DEBUG, index .. " => " .. value)
        if can_use_token_auth_method(value, opts) then
          result = value
          log(DEBUG, "no configuration setting for option so select the first supported method specified by the OP: " .. result)
          break
        end
      end
    end
  else
    result = opts.token_endpoint_auth_method
  end

  -- set a sane default if auto-configuration failed
  if result == nil then
    result = "client_secret_basic"
  end

  log(DEBUG, "token_endpoint_auth_method result set to " .. result)

  return result
end

-- ensure that discovery and token auth configuration is available in opts
local function ensure_config(opts)
  local err
  err = openidc_ensure_discovered_data(opts)
  if err then
    return err
  end

  -- set the authentication method for the token endpoint
  opts.token_endpoint_auth_method = openidc_get_token_auth_method(opts)
end

-- query for discovery endpoint data
function openidc.get_discovery_doc(opts)
  local err = openidc_ensure_discovered_data(opts)
  if err then
    log(ERROR, "error getting endpoints definition using discovery endpoint")
  end

  return opts.discovery, err
end

local function openidc_jwks(url, force, ssl_verify, keepalive, timeout, exptime, proxy_opts, http_request_decorator)
  log(DEBUG, "openidc_jwks: URL is: " .. url .. " (force=" .. force .. ") (decorator=" .. (http_request_decorator and type(http_request_decorator) or "nil"))

  local json, err, v

  if force == 0 then
    v = openidc_cache_get("jwks", url)
  end

  if not v then

    log(DEBUG, "cannot use cached JWKS data; making call to jwks endpoint")
    -- make the call to the jwks endpoint
    local httpc = http.new()
    openidc_configure_timeouts(httpc, timeout)
    openidc_configure_proxy(httpc, proxy_opts)
    local res, error = httpc:request_uri(url, decorate_request(http_request_decorator, {
      ssl_verify = (ssl_verify ~= "no"),
      keepalive = (keepalive ~= "no")
    }))
    if not res then
      err = "accessing jwks url (" .. url .. ") failed: " .. error
      log(ERROR, err)
    else
      log(DEBUG, "response data: " .. res.body)
      json, err = openidc_parse_json_response(res)
      if json then
        openidc_cache_set("jwks", url, cjson.encode(json), exptime or 24 * 60 * 60)
      end
    end

  else
    json = cjson.decode(v)
  end

  return json, err
end

local function split_by_chunk(text, chunkSize)
  local s = {}
  for i = 1, #text, chunkSize do
    s[#s + 1] = text:sub(i, i + chunkSize - 1)
  end
  return s
end

local function get_jwk(keys, kid)

  local rsa_keys = {}
  for _, value in pairs(keys) do
    if value.kty == "RSA" and (not value.use or value.use == "sig") then
      table.insert(rsa_keys, value)
    end
  end

  if kid == nil then
    if #rsa_keys == 1 then
      log(DEBUG, "returning only RSA key of JWKS for keyid-less JWT")
      return rsa_keys[1], nil
    else
      return nil, "JWT doesn't specify kid but the keystore contains multiple RSA keys"
    end
  end
  for _, value in pairs(rsa_keys) do
    if value.kid == kid then
      return value, nil
    end
  end

  return nil, "RSA key with id " .. kid .. " not found"
end

local wrap = ('.'):rep(64)

local envelope = "-----BEGIN %s-----\n%s\n-----END %s-----\n"

local function der2pem(data, typ)
  typ = typ:upper() or "CERTIFICATE"
  data = b64(data)
  return string.format(envelope, typ, data:gsub(wrap, '%0\n', (#data - 1) / 64), typ)
end


local function encode_length(length)
  if length < 0x80 then
    return string.char(length)
  elseif length < 0x100 then
    return string.char(0x81, length)
  elseif length < 0x10000 then
    return string.char(0x82, math.floor(length / 0x100), length % 0x100)
  end
  error("Can't encode lengths over 65535")
end


local function encode_sequence(array, of)
  local encoded_array = array
  if of then
    encoded_array = {}
    for i = 1, #array do
      encoded_array[i] = of(array[i])
    end
  end
  encoded_array = table.concat(encoded_array)

  return string.char(0x30) .. encode_length(#encoded_array) .. encoded_array
end

local function encode_binary_integer(bytes)
  if bytes:byte(1) > 127 then
    -- We currenly only use this for unsigned integers,
    -- however since the high bit is set here, it would look
    -- like a negative signed int, so prefix with zeroes
    bytes = "\0" .. bytes
  end
  return "\2" .. encode_length(#bytes) .. bytes
end

local function encode_sequence_of_integer(array)
  return encode_sequence(array, encode_binary_integer)
end

local function encode_bit_string(array)
  local s = "\0" .. array -- first octet holds the number of unused bits
  return "\3" .. encode_length(#s) .. s
end

local function openidc_pem_from_x5c(x5c)
  log(DEBUG, "Found x5c, getting PEM public key from x5c entry of json public key")
  local chunks = split_by_chunk(x5c[1], 64)
  local pem = "-----BEGIN CERTIFICATE-----\n" ..
      table.concat(chunks, "\n") ..
      "\n-----END CERTIFICATE-----"
  log(DEBUG, "Generated PEM key from x5c:", pem)
  return pem
end

local function openidc_pem_from_rsa_n_and_e(n, e)
  log(DEBUG, "getting PEM public key from n and e parameters of json public key")

  local der_key = {
    unb64url(n), unb64url(e)
  }
  local encoded_key = encode_sequence_of_integer(der_key)
  local pem = der2pem(encode_sequence({
    encode_sequence({
      "\6\9\42\134\72\134\247\13\1\1\1" -- OID :rsaEncryption
          .. "\5\0" -- ASN.1 NULL of length 0
    }),
    encode_bit_string(encoded_key)
  }), "PUBLIC KEY")
  log(DEBUG, "Generated pem key from n and e: ", pem)
  return pem
end

local function openidc_pem_from_jwk(opts, kid)
  local err = openidc_ensure_discovered_data(opts)
  if err then
    return nil, err
  end

  if not opts.discovery.jwks_uri or not (type(opts.discovery.jwks_uri) == "string") or (opts.discovery.jwks_uri == "") then
    return nil, "opts.discovery.jwks_uri is not present or not a string"
  end

  local cache_id = opts.discovery.jwks_uri .. '#' .. (kid or '')
  local v = openidc_cache_get("jwks", cache_id)

  if v then
    return v
  end

  local jwk, jwks

  for force = 0, 1 do
    jwks, err = openidc_jwks(opts.discovery.jwks_uri, force, opts.ssl_verify, opts.keepalive, opts.timeout, opts.jwk_expires_in, opts.proxy_opts,
                             opts.http_request_decorator)
    if err then
      return nil, err
    end

    jwk, err = get_jwk(jwks.keys, kid)

    if jwk and not err then
      break
    end
  end

  if err then
    return nil, err
  end

  local x5c = jwk.x5c
  if x5c and type(x5c) ~= 'table' then
    log(WARN, "Found invalid JWK with x5c claim not being an array but a " .. type(x5c))
    x5c = nil
  end
  if x5c and #(jwk.x5c) == 0 then
    log(WARN, "Found invalid JWK with empty x5c array, ignoring x5c claim")
    x5c = nil
  end

  local pem
  if x5c then
    pem = openidc_pem_from_x5c(x5c)
  elseif jwk.kty == "RSA" and jwk.n and jwk.e then
    pem = openidc_pem_from_rsa_n_and_e(jwk.n, jwk.e)
  else
    return nil, "don't know how to create RSA key/cert for " .. cjson.encode(jwk)
  end

  openidc_cache_set("jwks", cache_id, pem, opts.jwk_expires_in or 24 * 60 * 60)
  return pem
end

-- does lua-resty-jwt and/or we know how to handle the algorithm of the JWT?
local function is_algorithm_supported(jwt_header)
  return jwt_header and jwt_header.alg and (jwt_header.alg == "none"
      or string.sub(jwt_header.alg, 1, 2) == "RS"
      or string.sub(jwt_header.alg, 1, 2) == "HS")
end

-- is the JWT signing algorithm an asymmetric one whose key might be
-- obtained from the discovery endpoint?
local function uses_asymmetric_algorithm(jwt_header)
  return string.sub(jwt_header.alg, 1, 2) == "RS"
end

-- is the JWT signing algorithm one that has been expected?
local function is_algorithm_expected(jwt_header, expected_algs)
  if expected_algs == nil or not jwt_header or not jwt_header.alg then
    return true
  end
  if type(expected_algs) == 'string' then
    return expected_algs == jwt_header.alg
  end

  for _, alg in ipairs(expected_algs) do
    if alg == jwt_header.alg then
      return true
    end
  end
  return false
end

-- parse a JWT and verify its signature (if present)
local function openidc_load_jwt_and_verify_crypto(opts, jwt_string, asymmetric_secret,
symmetric_secret, expected_algs, ...)
  local r_jwt = require("resty.jwt")
  local enc_hdr, enc_payload, enc_sign = string.match(jwt_string, '^(.+)%.(.+)%.(.*)$')
  if enc_payload and (not enc_sign or enc_sign == "") then
    local jwt = openidc_load_jwt_none_alg(enc_hdr, enc_payload)
    if jwt then
      if opts.accept_none_alg then
        log(DEBUG, "accept JWT with alg \"none\" and no signature")
        return jwt
      else
        return jwt, "token uses \"none\" alg but accept_none_alg is not enabled"
      end
    end -- otherwise the JWT is invalid and load_jwt produces an error
  end

  local jwt_obj = r_jwt:load_jwt(jwt_string, nil)
  if not jwt_obj.valid then
    local reason = "invalid jwt"
    if jwt_obj.reason then
      reason = reason .. ": " .. jwt_obj.reason
    end
    return nil, reason
  end

  if not is_algorithm_expected(jwt_obj.header, expected_algs) then
    local alg = jwt_obj.header and jwt_obj.header.alg or "no algorithm at all"
    return nil, "token is signed by unexpected algorithm \"" .. alg .. "\""
  end

  local secret
  if is_algorithm_supported(jwt_obj.header) then
    if uses_asymmetric_algorithm(jwt_obj.header) then
      if opts.secret then
        log(WARN, "using deprecated option `opts.secret` for asymmetric key; switch to `opts.public_key` instead")
      end
      secret = asymmetric_secret or opts.secret
      if not secret and opts.discovery then
        log(DEBUG, "using discovery to find key")
        local err
        secret, err = openidc_pem_from_jwk(opts, jwt_obj.header.kid)

        if secret == nil then
          log(ERROR, err)
          return nil, err
        end
      end
    else
      if opts.secret then
        log(WARN, "using deprecated option `opts.secret` for symmetric key; switch to `opts.symmetric_key` instead")
      end
      secret = symmetric_secret or opts.secret
    end
  end

  if #{ ... } == 0 then
    -- an empty list of claim specs makes lua-resty-jwt add default
    -- validators for the exp and nbf claims if they are
    -- present. These validators need to know the configured slack
    -- value
    local jwt_validators = require("resty.jwt-validators")
    jwt_validators.set_system_leeway(opts.iat_slack and opts.iat_slack or 120)
  end

  jwt_obj = r_jwt:verify_jwt_obj(secret, jwt_obj, ...)
  if jwt_obj then
    log(DEBUG, "jwt: ", cjson.encode(jwt_obj), " ,valid: ", jwt_obj.valid, ", verified: ", jwt_obj.verified)
  end
  if not jwt_obj.verified then
    local reason = "jwt signature verification failed"
    if jwt_obj.reason then
      reason = reason .. ": " .. jwt_obj.reason
    end
    return jwt_obj, reason
  end
  return jwt_obj
end

--
-- Load and validate id token from the id_token properties of the token endpoint response
-- Parameters :
--     - opts the openidc module options
--     - jwt_id_token the id_token from the id_token properties of the token endpoint response
--     - nonce the nonce sent in the authorization request
-- Return the id_token, nil if valid
-- Return nil, the error if invalid
--
local function openidc_load_and_validate_jwt_id_token(opts, jwt_id_token, nonce)

  local jwt_obj, err = openidc_load_jwt_and_verify_crypto(opts, jwt_id_token, opts.public_key, opts.client_secret,
    opts.discovery.id_token_signing_alg_values_supported)
  if err then
    local alg = (jwt_obj and jwt_obj.header and jwt_obj.header.alg) or ''
    local is_unsupported_signature_error = jwt_obj and not jwt_obj.verified and not is_algorithm_supported(jwt_obj.header)
    if is_unsupported_signature_error then
      if opts.accept_unsupported_alg == nil or opts.accept_unsupported_alg then
        log(WARN, "ignored id_token signature as algorithm '" .. alg .. "' is not supported")
      else
        err = "token is signed using algorithm \"" .. alg .. "\" which is not supported by lua-resty-jwt"
        log(ERROR, err)
        return nil, err
      end
    else
      log(ERROR, "id_token '" .. alg .. "' signature verification failed")
      return nil, err
    end
  end
  local id_token = jwt_obj.payload

  log(DEBUG, "id_token header: ", cjson.encode(jwt_obj.header))
  log(DEBUG, "id_token payload: ", cjson.encode(jwt_obj.payload))

  -- validate the id_token contents
  if openidc_validate_id_token(opts, id_token, nonce) == false then
    err = "id_token validation failed"
    log(ERROR, err)
    return nil, err
  end

  return id_token
end

local function openidc_authorization_state(session, state)
  local authorization_states = session:get("authorization_states") or {}
  local authorization_state = authorization_states[state]
  if authorization_state then
    return authorization_state, authorization_states
  end

  local legacy_state = session:get("state")
  if state == legacy_state then
    return {
      nonce = session:get("nonce"),
      code_verifier = session:get("code_verifier"),
      original_url = session:get("original_url")
    }, authorization_states
  end

  return nil, authorization_states, legacy_state
end

-- handle a "code" authorization response from the OP
local function openidc_authorization_response(opts, session)
  local args, err, log_err, client_err

  if opts.response_mode and opts.response_mode == "form_post" then
    ngx.req.read_body()
    args = ngx.req.get_post_args()
  else
    args = ngx.req.get_uri_args()
  end

  if not args.code or not args.state then
    err = "unhandled request to the redirect_uri: " .. ngx.var.request_uri
    log(ERROR, err)
    return nil, err, session:get("original_url"), session
  end

  -- check that the state returned in the response against the session; prevents CSRF
  local authorization_state, authorization_states, restored_state = openidc_authorization_state(session, args.state)
  if not authorization_state then
    log_err = "state from argument: " .. (args.state and args.state or "nil") .. " does not match state restored from session: " .. (restored_state and restored_state or "nil")
    client_err = "state from argument does not match state restored from session"
    log(ERROR, log_err)
    return nil, client_err, session:get("original_url"), session
  end
  local original_url = openidc_safe_return_url(authorization_state.original_url or session:get("original_url"))

  err = ensure_config(opts)
  if err then
    return nil, err, original_url, session
  end

  -- check the iss if returned from the OP
  if args.iss and args.iss ~= opts.discovery.issuer then
    log_err = "iss from argument: " .. args.iss .. " does not match expected issuer: " .. opts.discovery.issuer
    client_err = "iss from argument does not match expected issuer"
    log(ERROR, log_err)
    return nil, client_err, original_url, session
  end

  -- check the client_id if returned from the OP
  if args.client_id and args.client_id ~= opts.client_id then
    log_err = "client_id from argument: " .. args.client_id .. " does not match expected client_id: " .. opts.client_id
    client_err = "client_id from argument does not match expected client_id"
    log(ERROR, log_err)
    return nil, client_err, original_url, session
  end

  -- assemble the parameters to the token endpoint
  local body = {
    grant_type = "authorization_code",
    code = args.code,
    redirect_uri = openidc_get_redirect_uri(opts, session),
    state = args.state,
    code_verifier = authorization_state.code_verifier
  }

  log(DEBUG, "Authentication with OP done -> Calling OP Token Endpoint to obtain tokens")

  local current_time = ngx.time()
  -- make the call to the token endpoint
  local json
  json, err = openidc.call_token_endpoint(opts, opts.discovery.token_endpoint, body, opts.token_endpoint_auth_method)
  if err then
    return nil, err, original_url, session
  end

  local id_token, err = openidc_load_and_validate_jwt_id_token(opts, json.id_token, authorization_state.nonce);
  if err then
    return nil, err, original_url, session
  end

  -- mark this sessions as authenticated
  session:set("authenticated", true)
  authorization_states[args.state] = nil
  if next(authorization_states) then
    session:set("authorization_states", authorization_states)
  else
    session:set("authorization_states", nil)
  end
  if session:get("state") == args.state then
    session:set("nonce", nil)
    session:set("state", nil)
    session:set("code_verifier", nil)
  end

  if store_in_session(opts, 'id_token') then
    session:set("id_token", id_token)
  end

  if opts.use_dpop and json._dpop_nonce then
    session:set("dpop_token_nonce", json._dpop_nonce)
  end

  if store_in_session(opts, 'user') then
    -- call the user info endpoint
    -- TODO: should this error be checked?
    local user
    user, err = openidc.call_userinfo_endpoint(opts, json.access_token)

    if err then
      log(ERROR, "error calling userinfo endpoint: " .. err)
    elseif user then
      if id_token.sub ~= user.sub then
        err = "\"sub\" claim in id_token (\"" .. (id_token.sub or "null") .. "\") is not equal to the \"sub\" claim returned from the userinfo endpoint (\"" .. (user.sub or "null") .. "\")"
        log(ERROR, err)
      else
        session:set("user", user)
      end
    end
  end

  if store_in_session(opts, 'enc_id_token') then
    session:set("enc_id_token", json.id_token)
  end

  if store_in_session(opts, 'access_token') then
    session:set("access_token", json.access_token)
    session:set("access_token_expiration", current_time + openidc_access_token_expires_in(opts, json.expires_in))

    if json.refresh_token ~= nil then
      session:set("refresh_token", json.refresh_token)
    end
  end

  if opts.lifecycle and opts.lifecycle.on_authenticated then
    err = opts.lifecycle.on_authenticated(session, id_token, json)
    if err then
      log(WARN, "failed in `on_authenticated` handler: " .. err)
      return nil, err, original_url, session
    end
  end

  -- save the session with the obtained id_token
  local res
  res, err = session:save()
  if err then
    log(WARN, "unable to save session: " .. err)
    return nil, err, original_url, session
  end

  -- redirect to the URL that was accessed originally
  log(DEBUG, "OIDC Authorization Code Flow completed -> Redirecting to original URL (" .. original_url .. ")")
  ngx.redirect(original_url)
  return nil, nil, original_url, session
end

-- token revocation (RFC 7009)
local function openidc_revoke_token(opts, token_type_hint, token)
  if not opts.discovery.revocation_endpoint then
    log(DEBUG, "no revocation endpoint supplied. unable to revoke " .. token_type_hint .. ".")
    return nil
  end

  local token_type_hint = token_type_hint or nil
  local body = {
    token = token
  }
  if token_type_hint then
    body['token_type_hint'] = token_type_hint
  end
  local token_type_log = token_type_hint or 'token'

  -- ensure revocation endpoint auth method is properly discovered
  local err = ensure_config(opts)
  if err then
    log(ERROR, "revocation of " .. token_type_log .. " unsuccessful: " .. err)
    return false
  end

  -- call the revocation endpoint
  local _
  _, err = openidc.call_token_endpoint(opts, opts.discovery.revocation_endpoint, body, opts.token_endpoint_auth_method, "revocation", true)
  if err then
    log(ERROR, "revocation of " .. token_type_log .. " unsuccessful: " .. err)
    return false
  else
    log(DEBUG, "revocation of " .. token_type_log .. " successful")
    return true
  end
end

function openidc.revoke_token(opts, token_type_hint, token)
  local err = openidc_ensure_discovered_data(opts)
  if err then
    log(ERROR, "revocation of " .. (token_type_hint or "token (no type specified)") .. " unsuccessful: " .. err)
    return false
  end

  return openidc_revoke_token(opts, token_type_hint, token)
end

function openidc.revoke_tokens(opts, session)
  local err = openidc_ensure_discovered_data(opts)
  if err then
    log(ERROR, "revocation of tokens unsuccessful: " .. err)
    return false
  end

  local access_token = session:get("access_token")
  local refresh_token = session:get("refresh_token")

  local access_token_revoke, refresh_token_revoke
  if refresh_token then
    access_token_revoke = openidc_revoke_token(opts, "refresh_token", refresh_token)
  end
  if access_token then
    refresh_token_revoke = openidc_revoke_token(opts, "access_token", access_token)
  end
  return access_token_revoke and refresh_token_revoke
end

local openidc_transparent_pixel = "\137\080\078\071\013\010\026\010\000\000\000\013\073\072\068\082" ..
    "\000\000\000\001\000\000\000\001\008\004\000\000\000\181\028\012" ..
    "\002\000\000\000\011\073\068\065\084\120\156\099\250\207\000\000" ..
    "\002\007\001\002\154\028\049\113\000\000\000\000\073\069\078\068" ..
    "\174\066\096\130"

local function request_prefers_png_over_html()
  local headers = ngx.req.get_headers()
  local header = get_first(headers['Accept'])
  if not header then return false end

  -- https://httpwg.org/specs/rfc9110.html#field.accept
  local accepted = {}
  local function append_accepted_type(media_range_and_quality)
    local media_range, quality = media_range_and_quality:match("(.+)%s*;%s*q=%s*([^%s]+)")
    if media_range and quality then
      accepted[#accepted + 1] = {media_range=media_range, quality=tonumber(quality)}
    else
      accepted[#accepted + 1] = {media_range=media_range_and_quality, quality=1}
    end
  end
  header:gsub("[^,]+", append_accepted_type)

  table.sort(accepted, function(a1, a2)
      return a1.quality > a2.quality
  end)

  for _, a in ipairs(accepted) do
    if a.media_range:find("text/html") or a.media_range:find("application/xhtml%+xml") then
      return false
    end
    if a.media_range:find("image/png") then
      return true
    end
  end
  return false
end

-- Refreshes of a refresh token are serialized in the refresh store: `opts.refresh_store`,
-- which several NGINX instances can share, or else the shared dictionary `refresh`. The
-- tokens of a refresh are kept under the digest of the issuer, the client and the refresh
-- token that was used, so that a request with a stale cookie goes on with them and a logout
-- revokes them. A logout marks the refresh token, so that a refresh that is still running
-- revokes its tokens. Until the tokens are published, what is known of a refresh is kept as
-- its state, so that a request that finds a refresh that did not finish, or whose outcome is
-- unknown, fails instead of using a refresh token that may be spent.
local function refresh_keys(opts, refresh_token)
  -- Opaque refresh tokens are scoped to the issuer and client.
  local scope = { opts.discovery.issuer or opts.discovery.token_endpoint or "", opts.client_id or "", refresh_token }
  local digest = b64url(openidc_sha256(cjson.encode(scope)))
  return {
    lock = "openidc-refresh-lock:" .. digest,
    result = "openidc-refresh-result:" .. digest,
    logout = "openidc-refresh-logout:" .. digest,
    revoke = "openidc-refresh-revoke:" .. digest,
    state = "openidc-refresh-state:" .. digest,
  }
end

-- the lock must outlive a call of the token endpoint: the connect, send and read timeouts
-- (opts.timeout is in milliseconds, and 60 seconds when it is not set), twice with a DPoP
-- nonce that is requested
local function refresh_lock_exptime(opts)
  local timeout = opts.timeout
  local milliseconds
  if type(timeout) == "table" then
    milliseconds = (timeout.connect or 60000) + (timeout.send or 60000) + (timeout.read or 60000)
  else
    milliseconds = (timeout or 60000) * 3
  end
  return opts.refresh_lock_exptime or (milliseconds / 1000 * (opts.use_dpop and 2 or 1) + 1)
end

-- an error for refresh lock options that cannot be used: a lock that never expires would
-- block its refresh token for good
local function check_refresh_lock_opts(opts)
  local timeout = opts.refresh_lock_timeout
  if timeout ~= nil and (type(timeout) ~= "number" or timeout < 0) then
    return "refresh_lock_timeout must be a non-negative number"
  end
  local exptime = opts.refresh_lock_exptime
  if exptime ~= nil and (type(exptime) ~= "number" or exptime <= 0) then
    return "refresh_lock_exptime must be a positive number"
  end
end

local refresh_store_methods = { "get", "add", "set", "expire", "delete", "compare_and_delete" }

-- opts.refresh_store, which has the methods of a shared dictionary that are used here, or the
-- shared dictionary `refresh`, or nil; and an error for a store that cannot be used
local function get_refresh_dict(opts)
  local store = opts.refresh_store
  if store == nil then
    return ngx.shared.refresh
  end
  if type(store) ~= "table" then
    return nil, "refresh_store must be a table"
  end
  for _, name in ipairs(refresh_store_methods) do
    if type(store[name]) ~= "function" then
      return nil, "refresh_store must have the method " .. name
    end
  end
  return store
end

-- the value, or nil, and an error only when the store could not be read, which is logged
local function read_refresh_dict(dict, key)
  local value, err = dict:get(key)
  if value == nil and err then
    err = "unable to read the refresh store: " .. tostring(err)
    log(WARN, err)
    return nil, err
  end
  return value
end

-- releases the lock unless it expired and another request took it
local function release_refresh_lock(dict, lock_key, owner)
  if dict ~= ngx.shared.refresh then
    -- another instance can take the lock between a get and a delete
    local ok, err = dict:compare_and_delete(lock_key, owner)
    if not ok then
      log(WARN, "failed to release the refresh lock: ", err)
    end
  elseif dict:get(lock_key) == owner then
    dict:delete(lock_key)
  end
end

-- returns whether the tokens could be published
local function publish_refresh_result(dict, result_key, json, ttl)
  local ok, err = dict:set(result_key, cjson_s.encode({ json = json, at = ngx.now() }), ttl)
  if not ok then
    log(WARN, "failed to publish the refreshed tokens: ", err)
  end
  return ok
end

-- The tokens that another request has refreshed from refresh_token, the time of it and
-- whether they have expired. A rotated refresh token is spent, so its tokens are returned
-- even when they have expired, to go on with the refresh token that they hold. Tokens that
-- were expired when they were issued, because of the leeway, are shared for a second by the
-- requests that come at once, as long as the OP still accepts them. Without rotation tokens
-- that have expired are refreshed again. Returns nil and an error when the store fails.
local function get_refresh_result(dict, result_key, opts, refresh_token)
  local value, err = read_refresh_dict(dict, result_key)
  if err then
    return nil, err
  end
  local published = value and cjson_s.decode(value)
  local json = published and published.json
  if not json then
    return nil
  end
  local rotated = json.refresh_token and json.refresh_token ~= refresh_token
  local lifetime = openidc_access_token_expires_in(opts, json.expires_in)
  local shared = 0
  if rotated then
    shared = math.min(1, (json.expires_in or opts.access_token_expires_in or 3600) - 1)
  end
  local expired = published.at + math.max(lifetime, shared) <= ngx.now()
  if rotated then
    return json, published.at, expired
  elseif not expired then
    return json, published.at, false
  end
  dict:delete(result_key)
end

local stale_refresh_error = "cached access token expired; retry with the latest session cookie"

-- Starting authorization saves the session and can win the exchange before the
-- refresh owner saves its new tokens. Tell authenticate to leave the cookie alone.
local function refresh_error_without_redirect(err)
  return nil, err, nil, true
end

-- returns "locked", or "completed" with the tokens of another refresh, the time of it and
-- whether they have expired, or nil and an error; never goes on without the lock, as a refresh
-- token that is used twice can revoke the tokens of the user. A read only request does not take
-- the lock: it gets an error when there are no tokens to use.
local function acquire_refresh_lock(dict, opts, refresh_token, keys, owner, read_only)
  local lock_key, result_key, state_key = keys.lock, keys.result, keys.state
  local exptime = refresh_lock_exptime(opts)
  local timeout = opts.refresh_lock_timeout or exptime
  local elapsed, step = 0, 0.001
  while true do
    local json, at, expired = get_refresh_result(dict, result_key, opts, refresh_token)
    if json then
      return "completed", json, at, expired
    end
    if at or read_only then
      return nil, at or stale_refresh_error
    end
    local ok, err = dict:add(lock_key, owner, exptime)
    if ok then
      -- the previous owner publishes before it releases the lock
      json, at, expired = get_refresh_result(dict, result_key, opts, refresh_token)
      if json or at then
        release_refresh_lock(dict, lock_key, owner)
        return json and "completed", json or at, at, expired
      end
      -- a refresh with this refresh token that did not publish its tokens: it is still
      -- running after its lock expired, or it failed, or its outcome is unknown
      local state
      state, err = read_refresh_dict(dict, state_key)
      if state or err then
        release_refresh_lock(dict, lock_key, owner)
        return nil, err or "the refresh of another request " ..
          (state == "started" and "did not finish" or state)
      end
      ok, err = dict:set(state_key, "started", 2 * exptime)
      if not ok then
        release_refresh_lock(dict, lock_key, owner)
        return nil, "unable to record the refresh: " .. tostring(err)
      end
      return "locked"
    end
    if err ~= "exists" then
      return nil, "unable to lock the refresh: " .. tostring(err)
    end
    if elapsed >= timeout then
      return nil, "timeout"
    end
    step = math.min(step, timeout - elapsed)
    ngx.sleep(step)
    elapsed = elapsed + step
    step = math.min(step * 2, 0.1)
  end
end

-- The most refreshes of the chain that a request makes: the tokens of a refresh that were
-- expired when they were issued lead to the next refresh token, which is rotated again.
-- Only a safety bound, as the tokens are shared while the OP accepts them.
local refresh_chain_max = 3

-- Refreshes the tokens as the owner of the lock: calls the token endpoint, publishes the
-- tokens or what is known of the refresh, and releases the lock. Returns the tokens, or nil
-- and an error, which is not followed by an authorization when the session is logged out.
local function refresh_as_owner(dict, opts, session, keys, owner, call)
  local json, err, status
  local outcome
  -- Keep the mapping through validation and on_regenerated. The stale window
  -- starts when a request successfully saves the session, not at publication.
  local ttl = math.max(session.stale_ttl or 1, 1)
  if session.exchange_once then
    ttl = math.max(ttl, refresh_lock_exptime(opts))
  end
  local logged_out, store_err = read_refresh_dict(dict, keys.logout)
  if store_err then
    -- the refresh token has not been used yet, so a later request can try again
    dict:delete(keys.state)
    release_refresh_lock(dict, keys.lock, owner)
    return refresh_error_without_redirect("unable to coordinate the refresh: " .. store_err)
  end
  if not logged_out then
    json, err, status = call()
    if err then
      err = tostring(err):sub(1, 300)
      -- an error response of the OP did not use the refresh token, anything else may have
      if status and status >= 400 and status < 500 then
        outcome = "failed: " .. err
      else
        outcome = "has an unknown outcome: " .. err
      end
    -- publish before the release, so that a waiting request finds the tokens
    elseif not publish_refresh_result(dict, keys.result, json, ttl) then
      outcome = "has an unknown outcome: the refreshed tokens could not be published"
      -- Keep only what logout needs if the full response does not fit.
      -- Never make this partial response available to refresh callers.
      if opts.revoke_tokens_on_logout then
        local tokens = { access_token = json.access_token, refresh_token = json.refresh_token }
        -- without evicting other entries of the shared dictionary
        local ok, set_err = (dict.safe_set or dict.set)(dict, keys.revoke, cjson.encode(tokens), ttl)
        if not ok then
          log(WARN, "unable to retain tokens for logout: ", set_err)
        end
      end
    end
  end
  if outcome then
    -- what the requests that come later need to know, until the session cookie is stale
    local state_ttl = status and status >= 400 and status < 500 and 10 or math.max(session.stale_ttl or 1, 1)
    if not err then
      state_ttl = ttl
    end
    if not dict:set(keys.state, outcome, state_ttl) then
      log(WARN, "failed to record the outcome of the refresh")
    end
  else
    dict:delete(keys.state)
  end
  release_refresh_lock(dict, keys.lock, owner)
  if not logged_out and not err and read_refresh_dict(dict, keys.logout) then
    -- a logout started while the token endpoint was called
    openidc_revoke_token(opts, "refresh_token", json.refresh_token)
    openidc_revoke_token(opts, "access_token", json.access_token)
    logged_out = true
  end
  if logged_out then
    return refresh_error_without_redirect("the session is logged out")
  end
  return not err and json or nil, err
end

local refresh_uncoordinated_logged

-- Calls the token endpoint to refresh the tokens, or returns the tokens that another request
-- has refreshed from the same refresh token. Returns the tokens and the time of the refresh,
-- when it was not this request. An error that must not be followed by an authorization, so that
-- the request that refreshes can save the session, has true as its fourth value.
local function refresh_tokens(opts, session, body)
  local call = function()
    return openidc.call_token_endpoint(opts, opts.discovery.token_endpoint, body, opts.token_endpoint_auth_method)
  end

  local dict, store_err = get_refresh_dict(opts)
  if store_err then
    return nil, store_err
  end
  if not dict then
    if session.state == "stale" then
      return refresh_error_without_redirect(stale_refresh_error)
    end
    if not refresh_uncoordinated_logged then
      refresh_uncoordinated_logged = true
      log(WARN, "the shared dictionary `refresh` is not declared: refreshes of a session " ..
          "are not coordinated, and a rotated refresh token can be used twice")
    end
    -- not the HTTP status that call() returns as the third value, which is a time here
    local json, err = call()
    return json, err
  end

  local opts_err = check_refresh_lock_opts(opts)
  if opts_err then
    return nil, opts_err
  end

  -- the tokens of a refresh that expired already are refreshed with the latest refresh token
  for hop = 1, refresh_chain_max do
    local keys = refresh_keys(opts, body.refresh_token)
    local owner = openidc_random_jti()
    -- With exchange_once only the new cookie can persist another rotation.
    -- Even a request opened before the exchange may already have lost the save race.
    local read_only = session.state == "stale" or (hop > 1 and session.exchange_once)
    local state, json, at, expired = acquire_refresh_lock(dict, opts, body.refresh_token, keys, owner, read_only)
    if not state then
      if json == stale_refresh_error then
        return refresh_error_without_redirect(json)
      end
      return refresh_error_without_redirect("unable to coordinate the refresh: " .. json)
    end

    if state == "locked" then
      return refresh_as_owner(dict, opts, session, keys, owner, call)
    end

    -- a logout that started after the refresh revokes these tokens
    local logged_out, logout_err = read_refresh_dict(dict, keys.logout)
    if logged_out or logout_err then
      return refresh_error_without_redirect(
        logout_err and "unable to coordinate the refresh: " .. logout_err or "the session is logged out")
    end
    log(DEBUG, "using the tokens that another request has already refreshed")
    if not expired then
      return json, nil, at
    end
    body.refresh_token = json.refresh_token
  end
  if session.exchange_once then
    return refresh_error_without_redirect(stale_refresh_error)
  end
  return nil, "the access token has expired again after it was refreshed"
end

-- the tokens that other requests have refreshed from the tokens of a stale cookie,
-- following the chain of refreshes. A logout marks each refresh token and waits for a refresh
-- that is running, so that the tokens of the refresh are published, or revoked by the refresh.
-- When the full response could not be published, the access and refresh tokens that were kept
-- for the logout are used.
local function refreshed_tokens(opts, refresh_token)
  local dict, opts_err = get_refresh_dict(opts)
  opts_err = opts_err or dict and check_refresh_lock_opts(opts)
  if opts_err then
    log(WARN, "the tokens of other refreshes are not revoked: " .. opts_err)
    return {}
  end
  local chain, seen = {}, {}
  while dict and refresh_token and not seen[refresh_token] do
    seen[refresh_token] = true
    local keys = refresh_keys(opts, refresh_token)
    local ok, err = dict:set(keys.logout, "1", refresh_lock_exptime(opts))
    if not ok then
      log(WARN, "logout may miss the tokens of a refresh in progress: ", err)
    end
    local elapsed = 0
    while read_refresh_dict(dict, keys.lock) and elapsed < (opts.refresh_lock_timeout or refresh_lock_exptime(opts)) do
      ngx.sleep(0.05)
      elapsed = elapsed + 0.05
    end
    local value = read_refresh_dict(dict, keys.result)
    local published = value and cjson_s.decode(value)
    local tokens = published and published.json
    if not tokens then
      local fallback = read_refresh_dict(dict, keys.revoke)
      tokens = fallback and cjson_s.decode(fallback)
    end
    if not tokens then
      local state = read_refresh_dict(dict, keys.state)
      if state and state:find("has an unknown outcome", 1, true) then
        log(WARN, "logout could not determine which successor tokens to revoke")
      end
      break
    end
    chain[#chain + 1] = tokens
    refresh_token = tokens.refresh_token
  end
  return chain
end

-- revoke the tokens, and the ones that other requests have refreshed from them
local function revoke_tokens_and_refreshed(opts, refresh_token, access_token)
  -- Mark logout and snapshot successors before network calls can outlive the cache.
  local chain = refreshed_tokens(opts, refresh_token)
  local revoked = { [refresh_token or ""] = true, [access_token or ""] = true }
  if refresh_token then
    openidc_revoke_token(opts, "refresh_token", refresh_token)
  end
  if access_token then
    openidc_revoke_token(opts, "access_token", access_token)
  end
  for _, json in ipairs(chain) do
    if json.refresh_token and not revoked[json.refresh_token] then
      revoked[json.refresh_token] = true
      openidc_revoke_token(opts, "refresh_token", json.refresh_token)
    end
    if json.access_token and not revoked[json.access_token] then
      revoked[json.access_token] = true
      openidc_revoke_token(opts, "access_token", json.access_token)
    end
  end
end

-- handle logout
local function openidc_logout(opts, session)
  local session_token = session:get("enc_id_token")
  local access_token = session:get("access_token")
  local refresh_token = session:get("refresh_token")
  local err

  if opts.lifecycle and opts.lifecycle.on_logout then
    err = opts.lifecycle.on_logout(session)
    if err then
      log(WARN, "failed in `on_logout` handler: " .. err)
      return err
    end
  end

  local destroy_err = openidc_destroy_session(session)

  if opts.revoke_tokens_on_logout then
    log(DEBUG, "revoke_tokens_on_logout is enabled. " ..
      "trying to revoke access and refresh tokens...")
    revoke_tokens_and_refreshed(opts, refresh_token, access_token)
  end

  -- report the failure instead of redirecting; the tokens are already revoked
  if destroy_err then
    return destroy_err
  end

  if request_prefers_png_over_html() then
    -- support for Ping Federate's proprietary logout protocol
    ngx.header["Cache-Control"] = "no-cache, no-store"
    ngx.header["Pragma"] = "no-cache"
    ngx.header["P3P"] = "CAO PSA OUR"
    ngx.header["Expires"] = "0"
    ngx.header["X-Frame-Options"] = "DENY"
    ngx.header.content_type = "image/png"
    ngx.print(openidc_transparent_pixel)
    ngx.exit(ngx.OK)
    return
  elseif opts.redirect_after_logout_uri or opts.discovery.end_session_endpoint then
    local uri
    if opts.redirect_after_logout_uri then
      uri = opts.redirect_after_logout_uri
    else
      uri = opts.discovery.end_session_endpoint
    end
    local params = {}
    if (opts.redirect_after_logout_with_id_token_hint or not opts.redirect_after_logout_uri) and session_token then
      params["id_token_hint"] = session_token
    elseif opts.redirect_after_logout_with_client_id and opts.client_id then
      params["client_id"] = opts.client_id
    end
    if opts.post_logout_redirect_uri then
      params["post_logout_redirect_uri"] = opts.post_logout_redirect_uri
    end
    return ngx.redirect(openidc_combine_uri(uri, params))
  elseif opts.discovery.ping_end_session_endpoint then
    local params = {}
    if opts.post_logout_redirect_uri then
      params["TargetResource"] = opts.post_logout_redirect_uri
    end
    return ngx.redirect(openidc_combine_uri(opts.discovery.ping_end_session_endpoint, params))
  end

  ngx.header.content_type = "text/html"
  ngx.say("<html><body>Logged Out</body></html>")
  ngx.exit(ngx.OK)
end

-- returns a valid access_token (eventually refreshing the token)
local function openidc_access_token(opts, session, try_to_renew)

  local err

  local access_token = session:get("access_token")
  if access_token == nil then
    return nil, err
  end

  local current_time = ngx.time()
  if current_time < session:get("access_token_expiration") then
    return access_token, err
  end

  if not try_to_renew then
    return nil, "token expired"
  end

  local refresh_token = session:get("refresh_token")
  if refresh_token == nil then
    return nil, "token expired and no refresh token available"
  end

  log(DEBUG, "refreshing expired access_token: ", access_token, " with: ", refresh_token)

  -- retrieve token endpoint URL from discovery endpoint if necessary
  err = ensure_config(opts)
  if err then
    return nil, err
  end

  -- assemble the parameters to the token endpoint
  local body = {
    grant_type = "refresh_token",
    refresh_token = refresh_token,
    scope = opts.scope and opts.scope or "openid email profile"
  }
  if opts.use_dpop then
    openidc_set_dpop_nonce("token", session:get("dpop_token_nonce"))
  end

  local json, at, no_redirect
  json, err, at, no_redirect = refresh_tokens(opts, session, body)
  if err then
    return nil, err, no_redirect
  end
  current_time = at and math.floor(at) or current_time
  local id_token
  if json.id_token then
    id_token, err = openidc_load_and_validate_jwt_id_token(opts, json.id_token, session:get("nonce"))
    if err then
      log(ERROR, "invalid id token, discarding tokens returned while refreshing")
      return nil, err
    end
  end
  log(DEBUG, "access_token refreshed: ", json.access_token, " updated refresh_token: ", json.refresh_token)

  session:set("access_token", json.access_token)
  session:set("access_token_expiration", current_time + openidc_access_token_expires_in(opts, json.expires_in))
  if opts.use_dpop and json._dpop_nonce then
    session:set("dpop_token_nonce", json._dpop_nonce)
  end
  if json.refresh_token then
    session:set("refresh_token", json.refresh_token)
  end

  if json.id_token and
      (store_in_session(opts, 'enc_id_token') or store_in_session(opts, 'id_token')) then
    log(DEBUG, "id_token refreshed: ", json.id_token)
    if store_in_session(opts, 'enc_id_token') then
      session:set("enc_id_token", json.id_token)
    end
    if store_in_session(opts, 'id_token') then
      session:set("id_token", id_token)
    end
  end

  if opts.lifecycle and opts.lifecycle.on_regenerated then
    err = opts.lifecycle.on_regenerated(session)
    if err then
      log(WARN, "failed in `on_regenerated` handler: " .. err)
      return nil, err
    end
  end

  -- save the session with the new access_token and optionally the new refresh_token and id_token
  local res
  res, err = session:save()
  if err then
    -- another request has already saved the session; go on with the refreshed tokens
    if session:is_stale() then
      log(DEBUG, "session was already saved by another request: " .. err)
      return session:get("access_token"), nil
    end

    log(ERROR, "failed to save session: " .. err)
    return nil, err
  end

  local dict = session.exchange_once and get_refresh_dict(opts)
  if dict then
    -- The winner may have used a cached result. Preserve its original issue time.
    local keys = refresh_keys(opts, refresh_token)
    local ttl = math.max(session.stale_ttl or 1, 1)
    if not dict:expire(keys.result, ttl) then
      dict:expire(keys.revoke, ttl)
      dict:expire(keys.state, ttl)
    end
  end
  return session:get("access_token"), err
end

local function openidc_get_path(uri)
  local without_query = uri:match("(.-)%?") or uri
  return without_query:match(".-//[^/]+(/.*)") or without_query
end

local function openidc_get_redirect_uri_path(opts)
  if opts.local_redirect_uri_path then
    return opts.local_redirect_uri_path
  end
  return opts.redirect_uri and openidc_get_path(opts.redirect_uri) or opts.redirect_uri_path
end

-- main routine for OpenID Connect user authentication
function openidc.authenticate(opts, target_url, unauth_action, session_or_opts)

  if opts.redirect_uri_path then
    log(WARN, "using deprecated option `opts.redirect_uri_path`; switch to using an absolute URI and `opts.redirect_uri` instead")
  end

  local err

  target_url = target_url or ngx.var.request_uri
  local path = openidc_get_path(target_url)

  local session
  if is_session(session_or_opts) then
    session = session_or_opts
  else
    -- logout only opens the session: a refresh would save it under a new id,
    -- and logout must revoke the id of the cookie that was sent
    local is_logout = path == (opts.logout_path or "/logout")
                   and path ~= openidc_get_redirect_uri_path(opts)
    session, err = openidc_start_session(session_or_opts, is_logout)
    if err then
      return nil, err, target_url, session
    end
  end

  local session_present = is_session_present(session)

  local access_token

  -- see if this is a request to the redirect_uri i.e. an authorization response
  if path == openidc_get_redirect_uri_path(opts) then
    log(DEBUG, "Redirect URI path (" .. path .. ") is currently navigated -> Processing authorization response coming from OP")

    if not session_present then
      err = "request to the redirect_uri path but there's no session state found"
      log(ERROR, err)
      return nil, err, target_url, session
    end

    return openidc_authorization_response(opts, session)
  end

  -- see if this is a request to logout
  if path == (opts.logout_path or "/logout") then
    log(DEBUG, "Logout path (" .. path .. ") is currently navigated -> Processing local session removal before redirecting to next step of logout process")

    err = ensure_config(opts)
    if err then
      return nil, err, session:get("original_url"), session
    end

    err = openidc_logout(opts, session)
    if err then
      return nil, err, target_url, session
    end
    return nil, nil, target_url, session
  end

  local token_expired = false
  local try_to_renew = opts.renew_access_token_on_expiry == nil or opts.renew_access_token_on_expiry
  local authenticated = session:get("authenticated")

  if session_present and authenticated
      and store_in_session(opts, 'access_token') then

    -- refresh access_token if necessary
    local no_redirect
    access_token, err, no_redirect = openidc_access_token(opts, session, try_to_renew)
    if no_redirect then
      return nil, err, target_url, session
    end
    if err then
      log(ERROR, "lost access token:" .. err)
      err = nil
    end
    if not access_token then
      token_expired = true
    end
  end

  local id_token = session:get("id_token")

  log(DEBUG,
    "session_present=", session_present,
    ", session.data.id_token=", id_token ~= nil,
    ", session.data.authenticated=", authenticated,
    ", opts.force_reauthorize=", opts.force_reauthorize,
    ", opts.renew_access_token_on_expiry=", opts.renew_access_token_on_expiry,
    ", try_to_renew=", try_to_renew,
    ", token_expired=", token_expired)

  -- if we are not authenticated then redirect to the OP for authentication
  -- the presence of the id_token is check for backwards compatibility
  if not session_present
      or not (id_token or authenticated)
      or opts.force_reauthorize
      or (try_to_renew and token_expired) then
    if unauth_action == "pass" then
      if token_expired then
        session:set("authenticated", false)
        return nil, 'token refresh failed', target_url, session
      end
      return nil, err, target_url, session
    end
    if unauth_action == 'deny' then
      return nil, 'unauthorized request', target_url, session
    end

    err = ensure_config(opts)
    if err then
      return nil, err, session:get("original_url"), session
    end

    log(DEBUG, "Authentication is required - Redirecting to OP Authorization endpoint")
    err = openidc_authorize(opts, session, target_url, opts.prompt)
    if err then
      return nil, err, session:get("original_url"), session
    end
    return nil, nil, target_url, session
  end

  -- silently reauthenticate if necessary (mainly used for session refresh/getting updated id_token data)
  if opts.refresh_session_interval ~= nil then
    local last_authenticated = session:get("last_authenticated")
    if last_authenticated == nil or (last_authenticated + opts.refresh_session_interval) < ngx.time() then
      err = ensure_config(opts)
      if err then
        return nil, err, session:get("original_url"), session
      end

      log(DEBUG, "Silent authentication is required - Redirecting to OP Authorization endpoint")
      err = openidc_authorize(opts, session, target_url, "none")
      if err then
        return nil, err, session:get("original_url"), session
      end
      return nil, nil, target_url, session
    end
  end

  if store_in_session(opts, 'id_token') then
    -- log id_token contents
    log(DEBUG, "id_token=", cjson.encode(id_token))
  end

  -- return the id_token to the caller Lua script for access control purposes
  return
  {
    id_token = id_token,
    access_token = access_token,
    user = session:get("user")
  },
  err,
  target_url,
  session
end

-- get a valid access_token (eventually refreshing the token), or nil if there's no valid access_token
function openidc.access_token(opts, session_opts)

  local session, err = openidc_start_session(session_opts)
  if err then
    if session then
      session:close()
    end
    return nil, err
  end
  local token, err = openidc_access_token(opts, session, true)
  session:close()
  return token, err
end


-- get an OAuth 2.0 bearer access token from the HTTP request cookies
local function openidc_get_bearer_access_token_from_cookie(opts)

  local err

  log(DEBUG, "getting bearer access token from Cookie")

  local accept_token_as = opts.auth_accept_token_as or "header"
  if accept_token_as:find("cookie") ~= 1 then
    return nil, "openidc_get_bearer_access_token_from_cookie called but auth_accept_token_as wants "
        .. opts.auth_accept_token_as
  end
  local divider = accept_token_as:find(':')
  local cookie_name = divider and accept_token_as:sub(divider + 1) or "PA.global"

  log(DEBUG, "bearer access token from cookie named: " .. cookie_name)

  local cookies = ngx.req.get_headers()["Cookie"]
  if not cookies then
    err = "no Cookie header found"
    log(ERROR, err)
    return nil, err
  end

  local cookie_value = ngx.var["cookie_" .. cookie_name]
  if not cookie_value then
    err = "no Cookie " .. cookie_name .. " found"
    log(ERROR, err)
  end

  return cookie_value, err
end


-- get an OAuth 2.0 bearer access token from the HTTP request
local function openidc_get_bearer_access_token(opts)

  local err

  local accept_token_as = opts.auth_accept_token_as or "header"

  if accept_token_as:find("cookie") == 1 then
    return openidc_get_bearer_access_token_from_cookie(opts)
  end

  -- get the access token from the Authorization header
  local headers = ngx.req.get_headers()
  local header_name = opts.auth_accept_token_as_header_name or "Authorization"
  local header = trim(get_first(headers[header_name]))

  if header == nil then
    err = "no Authorization header found"
    log(ERROR, err)
    return nil, err
  end

  local divider = header:find(' ')
  if divider == nil or divider == 0 or string.lower(header:sub(0, divider - 1)) ~= string.lower("Bearer") then
    err = "no Bearer authorization header value found"
    log(ERROR, err)
    return nil, err
  end

  local access_token = header:sub(divider + 1)
  if access_token == "" then
    err = "no Bearer access token value found"
    log(ERROR, err)
    return nil, err
  end

  return access_token, err
end

local function get_introspection_endpoint(opts)
  local introspection_endpoint = opts.introspection_endpoint
  if not introspection_endpoint then
    local err = openidc_ensure_discovered_data(opts)
    if err then
      return nil, "opts.introspection_endpoint not said and " .. err
    end
    local endpoint = opts.discovery and opts.discovery.introspection_endpoint
    if endpoint then
      return endpoint
    end
  end
  return introspection_endpoint
end

-- The endpoint is part of the cache key, so callers resolve it once per
-- introspection and pass it down instead of rediscovering it per key.
local function get_introspection_cache_prefix(opts, introspection_endpoint)
  return (opts.cache_segment and opts.cache_segment:gsub(',', '_') or 'DEFAULT') .. ','
    .. introspection_endpoint .. ','
    .. (opts.client_id or 'no-client_id') .. ','
    .. (opts.client_secret and 'secret' or 'no-client_secret') .. ':'
end

local function get_introspection_cache_key(opts, access_token, introspection_endpoint)
  return get_introspection_cache_prefix(opts, introspection_endpoint) .. access_token
end

local function get_cached_introspection(opts, access_token, introspection_endpoint)
  local introspection_cache_ignore = opts.introspection_cache_ignore or false
  if not introspection_cache_ignore then
    return openidc_cache_get("introspection",
                             get_introspection_cache_key(opts, access_token,
                                                         introspection_endpoint))
  end
end

local function set_cached_introspection(opts, access_token, introspection_endpoint,
                                        encoded_json, ttl)
  local introspection_cache_ignore = opts.introspection_cache_ignore or false
  if not introspection_cache_ignore then
    openidc_cache_set("introspection",
                      get_introspection_cache_key(opts, access_token,
                                                  introspection_endpoint),
                      encoded_json, ttl)
  end
end

local function introspection_failure(kind, http_status)
  return {
    kind = kind,
    http_status = http_status,
  }
end

-- Resolve the introspection endpoint once and classify the failure modes.
-- A failed discovery leaves opts.discovery as a URL string, so repeating this
-- within one introspection would repeat the discovery request as well.
local function resolve_introspection_endpoint(opts)
  local introspection_endpoint, err = get_introspection_endpoint(opts)
  if err then
    local kind = type(opts.discovery) == "string" and
      "endpoint_unavailable" or "configuration_error"
    local http_status = kind == "endpoint_unavailable" and
      ngx.HTTP_SERVICE_UNAVAILABLE or ngx.HTTP_INTERNAL_SERVER_ERROR
    return nil, err, introspection_failure(kind, http_status)
  end
  if not introspection_endpoint then
    return nil, "no endpoint URI for introspection",
      introspection_failure("configuration_error", ngx.HTTP_INTERNAL_SERVER_ERROR)
  end
  return introspection_endpoint
end

local function introspect_access_token(opts, access_token, introspection_endpoint)
  -- assemble the parameters to the introspection (token) endpoint
  local token_param_name = opts.introspection_token_param_name and opts.introspection_token_param_name or "token"

  local body = {}

  body[token_param_name] = access_token

  local use_legacy_introspection_body_auth = opts.introspection_endpoint_auth_method == nil
  if use_legacy_introspection_body_auth then
    if (opts.client_id or opts.client_secret) and not has_logged_legacy_introspection_body_auth_warning then
      log(WARN, "introspection_endpoint_auth_method is not set; sending introspection client credentials " ..
          "in the POST body is deprecated and will require explicit introspection_endpoint_auth_method = " ..
          "\"client_secret_post\" in a future release")
      has_logged_legacy_introspection_body_auth_warning = true
    end
    if opts.client_id then
      body.client_id = opts.client_id
    end
    if opts.client_secret then
      body.client_secret = opts.client_secret
    end
  end

  -- merge any provided extra parameters
  if opts.introspection_params then
    for key, val in pairs(opts.introspection_params) do body[key] = val end
  end

  -- call the introspection endpoint
  local err
  local json
  local endpoint_status
  local failure_kind
  json, err, endpoint_status, failure_kind = openidc.call_token_endpoint(
    opts, introspection_endpoint, body,
    opts.introspection_endpoint_auth_method, "introspection")

  if json == nil then
    local kind = failure_kind or "endpoint_unavailable"
    local http_status = kind == "configuration_error" and
      ngx.HTTP_INTERNAL_SERVER_ERROR or ngx.HTTP_SERVICE_UNAVAILABLE
    return json, err, endpoint_status,
      introspection_failure(kind, http_status)
  end

  if type(json) ~= "table" or type(json.active) ~= "boolean" then
    err = "introspection response active claim is not a boolean"
    return json, err, endpoint_status,
      introspection_failure("invalid_response", ngx.HTTP_SERVICE_UNAVAILABLE)
  end

  -- check if negative cache should be in use
  local introspection_enable_negative_cache = opts.introspection_enable_negative_cache or false
  if json.active == false and not introspection_enable_negative_cache then
    err = "invalid token"
    return json, err, endpoint_status,
      introspection_failure("invalid_token", ngx.HTTP_UNAUTHORIZED)
  end

  -- cache the results
  local introspection_cache_ignore = opts.introspection_cache_ignore or false
  local expiry_claim = opts.introspection_expiry_claim or "exp"


  if not introspection_cache_ignore and json[expiry_claim] then
    local introspection_interval = opts.introspection_interval or 0
    local ttl = json[expiry_claim]
    if expiry_claim == "exp" then --https://tools.ietf.org/html/rfc7662#section-2.2
      ttl = ttl - ngx.time()
    end
    if introspection_interval > 0 then
      if ttl > introspection_interval then
        ttl = introspection_interval
      end
    end
    log(DEBUG, "cache token ttl: " .. ttl)
    set_cached_introspection(opts, access_token, introspection_endpoint,
                             cjson.encode(json), ttl)
  end

  if json.active == false then
    err = "invalid token"
    return json, err, endpoint_status,
      introspection_failure("invalid_token", ngx.HTTP_UNAUTHORIZED)
  end

  return json, err, endpoint_status
end

local function decode_cached_introspection(value)
  local json = cjson_s.decode(value)
  local err

  if type(json) ~= "table" or type(json.active) ~= "boolean" then
    err = "cached introspection response active claim is not a boolean"
    return json, err, nil,
      introspection_failure("invalid_response", ngx.HTTP_SERVICE_UNAVAILABLE)
  end

  if json.active == false then
    err = "invalid cached token"
    return json, err, nil,
      introspection_failure("invalid_token", ngx.HTTP_UNAUTHORIZED)
  end

  return json, err
end

local function get_introspection_coordination_result(dict, cache_key,
    result_key_prefix, observed_owner)
  local cached_value = dict:get(cache_key)
  if cached_value then
    return "cached", cached_value
  end

  local completed_value = observed_owner and
    dict:get(result_key_prefix .. observed_owner)
  if completed_value then
    return "completed", completed_value
  end
end

local function acquire_introspection_lock(dict, key, owner, timeout, exptime,
    cache_key, result_key_prefix)
  local ok, err = dict:add(key, owner, exptime)
  if ok then
    return "locked"
  end
  if err ~= "exists" then
    return nil, err
  end

  local observed_owner = dict:get(key)
  local state, value = get_introspection_coordination_result(
    dict, cache_key, result_key_prefix, observed_owner)
  if state then
    return state, value
  end

  local elapsed = 0
  local step = 0.001
  while elapsed < timeout do
    step = math.min(step, timeout - elapsed)
    ngx.sleep(step)
    elapsed = elapsed + step

    -- The owner publishes before releasing its lock. Check its generation
    -- after sleeping and before attempting to become a new owner.
    state, value = get_introspection_coordination_result(
      dict, cache_key, result_key_prefix, observed_owner)
    if state then
      return state, value
    end

    ok, err = dict:add(key, owner, exptime)
    if ok then
      return "locked", nil, observed_owner
    end
    if err ~= "exists" then
      return nil, err
    end
    -- add() and get() are not atomic. If the first owner disappeared before
    -- it could be observed, remember the first later generation we can see.
    observed_owner = observed_owner or dict:get(key)

    step = math.min(step * 2, 0.5)
  end

  state, value = get_introspection_coordination_result(
    dict, cache_key, result_key_prefix, observed_owner)
  if state then
    return state, value
  end

  return nil, "timeout"
end

-- ngx.shared.DICT has no atomic compare-and-delete operation, so this owner
-- check only narrows the race window. The lock remains a lease: the owner must
-- normally finish and release it before exptime.
local function release_introspection_lock(dict, key, owner)
  if dict:get(key) == owner then
    dict:delete(key)
  end
end

local function publish_introspection_result(dict, key, value, ttl)
  local ok, err = dict:set(key, value, ttl)
  if not ok then
    log(WARN, "failed to publish introspection result: " .. err)
  end
end

-- main routine for OAuth 2.0 token introspection
function openidc.introspect(opts)

  -- get the access token from the request
  local access_token, err = openidc_get_bearer_access_token(opts)
  if access_token == nil then
    return nil, err, nil,
      introspection_failure("invalid_request", ngx.HTTP_UNAUTHORIZED)
  end

  -- Resolve the endpoint once. The cache keys and the token call all reuse
  -- this result, so an unavailable discovery endpoint is requested once per
  -- introspection rather than once per key.
  local introspection_endpoint, endpoint_err, endpoint_failure =
    resolve_introspection_endpoint(opts)
  if not introspection_endpoint then
    return nil, endpoint_err, nil, endpoint_failure
  end

  if opts.introspection_cache_ignore then
    return introspect_access_token(opts, access_token, introspection_endpoint)
  end

  -- avoid lock overhead for normal cache hits
  local value = get_cached_introspection(opts, access_token, introspection_endpoint)
  if value then
    return decode_cached_introspection(value)
  end

  -- Without the shared cache there is nowhere to coordinate workers. Preserve
  -- the existing uncached behavior for configurations that omit the dictionary.
  local introspection_cache = ngx.shared.introspection
  if not introspection_cache then
    return introspect_access_token(opts, access_token, introspection_endpoint)
  end

  local cache_key = get_introspection_cache_key(opts, access_token,
                                                introspection_endpoint)
  local digest = b64url(openidc_sha256(cache_key))
  local lock_key = "openidc-introspection-lock:" .. digest
  local result_key_prefix = "openidc-introspection-result:" .. digest .. ":"
  local lock_owner = openidc_random_jti()
  local lock_timeout = opts.introspection_lock_timeout or 5
  local lock_exptime = opts.introspection_lock_exptime or 30

  if type(lock_timeout) ~= "number" or lock_timeout < 0 then
    return nil, "introspection_lock_timeout must be a non-negative number", nil,
      introspection_failure("configuration_error", ngx.HTTP_INTERNAL_SERVER_ERROR)
  end
  if type(lock_exptime) ~= "number" or lock_exptime <= 0 then
    return nil, "introspection_lock_exptime must be a positive number", nil,
      introspection_failure("configuration_error", ngx.HTTP_INTERNAL_SERVER_ERROR)
  end

  local lock_state
  local coordination_value
  local observed_owner
  lock_state, coordination_value, observed_owner = acquire_introspection_lock(
    introspection_cache, lock_key, lock_owner, lock_timeout, lock_exptime,
    cache_key, result_key_prefix)
  if lock_state == "cached" then
    return decode_cached_introspection(coordination_value)
  end
  if lock_state == "completed" then
    local completed = cjson_s.decode(coordination_value)
    if completed then
      return completed.json, completed.err, completed.endpoint_status,
        completed.failure
    end
    log(WARN, "failed to decode published introspection result; " ..
        "falling back to direct introspection")
    return introspect_access_token(opts, access_token, introspection_endpoint)
  end
  if lock_state ~= "locked" then
    err = coordination_value
    -- Coordination is an optimization. Preserve the previous behavior when
    -- the lock is unavailable, while avoiding a duplicate call if the owner
    -- populated the cache immediately before the timeout.
    value = get_cached_introspection(opts, access_token, introspection_endpoint)
    if value then
      return decode_cached_introspection(value)
    end
    log(WARN, "failed to acquire introspection lock: ", err,
        "; falling back to direct introspection")
    return introspect_access_token(opts, access_token, introspection_endpoint)
  end

  -- Another request may have populated the regular cache while this request
  -- waited for the lock.
  value = get_cached_introspection(opts, access_token, introspection_endpoint)
  if value then
    release_introspection_lock(introspection_cache, lock_key, lock_owner)
    return decode_cached_introspection(value)
  end

  -- Responses which cannot enter the regular cache (including endpoint
  -- failures) are published briefly under the lock generation. Only requests
  -- which observed that generation while waiting can share the outcome.
  local completed_value = observed_owner and
    introspection_cache:get(result_key_prefix .. observed_owner)
  if completed_value and observed_owner then
    local completed = cjson_s.decode(completed_value)
    if completed then
      release_introspection_lock(introspection_cache, lock_key, lock_owner)
      return completed.json, completed.err, completed.endpoint_status,
        completed.failure
    end
  end

  local json
  local endpoint_status
  local failure
  json, err, endpoint_status, failure = introspect_access_token(
    opts, access_token, introspection_endpoint)

  -- A cacheable response is already visible to waiters. Publish only outcomes
  -- that the regular introspection cache did not retain.
  if not introspection_cache:get(cache_key) then
    local completed, encode_err = cjson_s.encode({
      json = json,
      err = err,
      endpoint_status = endpoint_status,
      failure = failure,
    })
    if completed then
      publish_introspection_result(
        introspection_cache, result_key_prefix .. lock_owner,
        completed, math.max(lock_timeout, 1))
    else
      log(WARN, "failed to encode introspection result: " .. encode_err)
    end
  end

  release_introspection_lock(introspection_cache, lock_key, lock_owner)
  return json, err, endpoint_status, failure

end

local function get_jwt_verification_cache_prefix(opts)
  local signing_alg_values_expected = (opts.accept_none_alg and 'none' or 'no-none')
  local expected_algs = opts.token_signing_alg_values_expected or {}
  if type(expected_algs) == 'string' then
    expected_algs = { expected_algs }
  end
  for _, alg in ipairs(expected_algs) do
    signing_alg_values_expected = signing_alg_values_expected .. ',' .. alg
  end
  return (opts.cache_segment and opts.cache_segment:gsub(',', '_') or 'DEFAULT') .. ','
    .. (opts.public_key or 'no-pubkey') .. ','
    .. (opts.symmetric_key or 'no-symkey') .. ','
    .. signing_alg_values_expected .. ':'
end

local function get_cached_jwt_verification(opts, access_token)
  local jwt_verification_cache_ignore = opts.jwt_verification_cache_ignore or false
  if not jwt_verification_cache_ignore then
    return openidc_cache_get("jwt_verification",
                             get_jwt_verification_cache_prefix(opts) .. access_token)
  end
end

local function set_cached_jwt_verification(opts, access_token, encoded_json, ttl)
  local jwt_verification_cache_ignore = opts.jwt_verification_cache_ignore or false
  if not jwt_verification_cache_ignore then
    openidc_cache_set("jwt_verification",
                      get_jwt_verification_cache_prefix(opts) .. access_token,
                      encoded_json, ttl)
  end
end

-- main routine for OAuth 2.0 JWT token validation
-- optional args are claim specs, see jwt-validators in resty.jwt
function openidc.jwt_verify(access_token, opts, ...)
  local err
  local json
  local has_claim_specs = select("#", ...) > 0
  local v
  if not has_claim_specs then
    v = get_cached_jwt_verification(opts, access_token)
  end

  local slack = opts.iat_slack and opts.iat_slack or 120
  if not v then
    local jwt_obj
    jwt_obj, err = openidc_load_jwt_and_verify_crypto(opts, access_token, opts.public_key, opts.symmetric_key,
      opts.token_signing_alg_values_expected, ...)
    if not err then
      json = jwt_obj.payload
      local encoded_json = cjson.encode(json)
      log(DEBUG, "jwt: ", encoded_json)

      if not has_claim_specs then
        set_cached_jwt_verification(opts, access_token, encoded_json,
                                    json.exp and json.exp - ngx.time() or 120)
      end
    end

  else
    -- decode from the cache
    json = cjson.decode(v)
  end

  -- check the token expiry
  if json then
    if json.exp and json.exp + slack < ngx.time() then
      log(ERROR, "token expired: json.exp=", json.exp, ", ngx.time()=", ngx.time())
      err = "JWT expired"
    end
  end

  return json, err
end

function openidc.bearer_jwt_verify(opts, ...)
  local json

  -- get the access token from the request
  local access_token, err = openidc_get_bearer_access_token(opts)
  if access_token == nil then
    return nil, err
  end

  log(DEBUG, "access_token: ", access_token)

  json, err = openidc.jwt_verify(access_token, opts, ...)
  return json, err, access_token
end

-- Passing nil to any of the arguments resets the configuration to default
function openidc.set_logging(new_log, new_levels)
  log = new_log and new_log or ngx.log
  DEBUG = new_levels.DEBUG and new_levels.DEBUG or ngx.DEBUG
  ERROR = new_levels.ERROR and new_levels.ERROR or ngx.ERR
  WARN = new_levels.WARN and new_levels.WARN or ngx.WARN
end

return openidc
