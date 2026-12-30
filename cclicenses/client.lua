-- Client for the CCLicenses API v1. Each session creates its own Ed25519 key pair and signs every
-- request; every answer must be signed with the key of your application.
--
-- Every error is a table with a kind and a message. The kinds are:
--   denied     the server answered, and the answer is no: wrong key, expired, banned, other computer...
--   untrusted  the answer cannot be trusted. Treat it as an attack, never as a network problem.
--   network    the server could not be reached.

local ed25519 = require("cclicenses.ed25519")
local read_json = require("cclicenses.json")
local sha2 = require("cclicenses.sha2")
local system = require("cclicenses.system")

local PIN_MISMATCH = 90 -- exit code of curl

local Client = {}
Client.__index = Client

local Problem = { __tostring = function(problem) return problem.message end }
local function fail(kind, message) error(setmetatable({ kind = kind, message = message }, Problem), 0) end

local function form(fields)
  local pairs_ = {}
  for i = 1, #fields, 2 do
    pairs_[#pairs_ + 1] = fields[i] .. "=" .. tostring(fields[i + 1]):gsub("[^%w%.~_-]", function(char) return ("%%%02X"):format(char:byte()) end)
  end
  return table.concat(pairs_, "&")
end

function Client.new(options)
  local scheme, host = options.api_url:match("^(%a+)://([^/:]+)")
  local is_local = host == "127.0.0.1" or host == "localhost"
  if scheme ~= "https" and not is_local then error("The API address must use https.", 0) end
  if options.api_url:find('[%s"\\]') then error("The API address is not valid.", 0) end
  if #options.public_key ~= 64 or options.public_key:find("[^0-9a-f]") then error("Set the 64-character public key of your application.", 0) end
  return setmetatable({
    url = options.api_url, app_name = options.app_name, owner_id = options.owner_id, pins = options.tls_pins or {},
    https_only = scheme == "https", server_key = sha2.from_hex(options.public_key),
  }, Client)
end

-- Opens a session. It does not grant access by itself: sign in afterwards.
function Client:hello(version, program_hash)
  self.key = ed25519.key_pair(system.random_bytes(32))
  self.counter = 0
  self.session_id = self:post({ "type", "hello", "cver", version, "chash", program_hash or "" }).sid
end

-- Signs in with a license key. The first time, the key is activated for this computer.
function Client:license(key, hwid) return self:call("license", { "key", key, "hwid", hwid }) end

-- Creates a user with a password, using a key nobody has used.
function Client:register(username, password, key, hwid) return self:call("register", { "username", username, "pass", password, "key", key, "hwid", hwid }) end

function Client:login(username, password, hwid, code) return self:call("login", { "username", username, "pass", password, "hwid", hwid, "code", code or "" }) end

-- Asks again if the license is still valid.
function Client:check() return self:call("check") end

-- Counts this computer against "Devices per user".
function Client:register_device() return self:call("device") end

-- Reads a value you created in console > Variables.
function Client:variable(id) return self:call("var", { "varid", id }).message end

-- Link to a file you added in console > Files. It works once and lasts 60 seconds.
function Client:file_url(id) return self:call("file", { "fileid", id }).url end

function Client:log(message) return self:call("log", { "message", message }) end

function Client:logout() return self:call("logout") end

function Client:call(type_, fields)
  if not self.session_id then error("Call hello first.", 0) end
  local body = form(fields or {})
  self.counter = self.counter + 1
  -- These six lines, in this order, are what the server verifies.
  local message = table.concat({ "CCL1", type_, self.session_id, self.counter, self.nonce, sha2.sha256_hex(body) }, "\n")
  local signature = sha2.to_hex(ed25519.sign(message, self.key))
  return self:post({ "type", type_, "sid", self.session_id, "ctr", self.counter, "n", self.nonce, "sig", signature, "p", body })
end

function Client:post(fields)
  table.move({ "app", self.app_name, "ownerid", self.owner_id, "cpub", sha2.to_hex(self.key.public) }, 1, 6, #fields + 1, fields)
  local status, headers, raw = system.post(self.url, form(fields), self.pins, self.https_only)
  if not status then
    if raw == PIN_MISMATCH then fail("untrusted", "The certificate of the server does not match the pinned keys.") end
    fail("network", headers)
  end
  local signature = headers["x-signature-ed25519"] or ""
  -- An unsigned 5xx comes from a proxy or a server that is down: a connection problem, not an answer.
  if status >= 500 and signature == "" then fail("network", ("The license server is not available (%d)."):format(status)) end
  if raw == "CC_INVALID_APP" then fail("denied", "Application not found. Check app_name and owner_id.") end

  -- Verify the exact bytes received, before reading anything from them.
  self:verify(headers["x-signature-timestamp"] or "", signature, raw)
  local data = read_json(raw)
  if data.ownerid ~= self.owner_id then fail("untrusted", "The answer belongs to another application.") end
  self.nonce = data.n or self.nonce
  if data.success ~= true then fail("denied", data.message or "Request rejected.") end
  return data
end

function Client:verify(timestamp, signature, body)
  if #timestamp ~= 10 or timestamp:find("%D") or #signature ~= 128 or signature:find("[^0-9a-f]") then fail("untrusted", "The answer is not signed.") end
  -- An old answer could have been recorded while the license was still valid.
  if math.abs(os.time() - tonumber(timestamp)) > 60 then fail("untrusted", "The answer is too old. Check the date and time of this computer.") end
  if not ed25519.verify(sha2.from_hex(signature), timestamp .. body, self.server_key) then fail("untrusted", "The signature of the answer is not valid.") end
end

return Client
