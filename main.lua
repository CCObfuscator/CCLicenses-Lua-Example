-- lua main.lua --hash   prints the hash to approve in console > App settings > Program hash

-- Find the files next to this one, and nowhere else.
local folder = arg[0]:match("^(.*[/\\])") or "./"
package.path, package.cpath = folder .. "?.lua", ""

local Client = require("cclicenses.client")
local Guard = require("cclicenses.guard")
local hardware_id = require("cclicenses.hardware")
local sha2 = require("cclicenses.sha2")
local system = require("cclicenses.system")
local config = require("config")

local KEY_FILE = "license.key"

local function trim(text) return text:match("^%s*(.-)%s*$") end

local function stop(text)
  io.stderr:write(text, "\n")
  os.exit(1)
end

-- SHA-256 of all the files of the program together. If you pack it in one file, use only that one.
local function program_hash()
  local hashes = ""
  for _, name in ipairs({ "main", "config", "cclicenses/client", "cclicenses/ed25519", "cclicenses/guard", "cclicenses/hardware", "cclicenses/json", "cclicenses/sha2", "cclicenses/system" }) do
    hashes = hashes .. sha2.sha256_hex(system.read(folder .. name .. ".lua"))
  end
  return sha2.sha256_hex(hashes)
end

if arg[1] == "--hash" then
  print(program_hash())
  os.exit(0)
end

local key = trim(system.read(KEY_FILE))
if key == "" then
  io.write("License key: ")
  io.flush()
  key = trim(io.read() or "")
end

local client, guard
local ok, problem = pcall(function()
  client = Client.new(config)
  guard = Guard.new({ client = client, key = key, hwid = hardware_id(config.app_name), version = config.version, program_hash = program_hash(), check_every = config.check_every })
  guard:start()
end)
if not ok then
  local titles = { denied = "Access denied: ", untrusted = "The license server cannot be trusted: ", network = "Could not reach the license server: " }
  stop((type(problem) == "table" and titles[problem.kind] or "") .. tostring(problem))
end

local file = assert(io.open(KEY_FILE, "w")) -- remember it only after it worked
file:write(key)
file:close()
print("License active until " .. os.date("%Y-%m-%d %H:%M", guard.expires_at))
print("Running. Press Ctrl+C to exit.")
io.flush()

-- ---- Your program starts here ----
-- Tip: keep something it needs on the server, such as a variable or a file, and ask for it now:
--   local settings = client:variable("settings")
local function work()
  os.execute(system.windows and "ping -n 2 127.0.0.1 >NUL" or "sleep 1") -- waits one second
end

while true do
  ok, problem = pcall(guard.update, guard)
  if not ok then stop("License stopped: " .. tostring(problem)) end -- in a real program: save your work first
  work()
end
