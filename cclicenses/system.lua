-- What Lua cannot do by itself: run a program, make secure random numbers and connect with TLS.
-- curl and PowerShell come with Windows 10 and newer; curl comes with macOS and most Linux systems.

local system = {}

system.windows = package.config:sub(1, 1) == "\\"
local root = os.getenv("SystemRoot") or "C:\\Windows"
-- Full paths: the first "curl" or "powershell" found in PATH could belong to someone else.
local curl = system.windows and root .. "\\System32\\curl.exe" or "curl"

function system.read(path)
  local file = io.open(path, "rb")
  if not file then return "" end
  local text = file:read("a")
  file:close()
  return text or ""
end

-- The command must never contain text that comes from the user or the server.
function system.run(command)
  -- cmd.exe removes the first and the last quote of the line, so it gets an extra pair.
  local pipe = io.popen(system.windows and '"' .. command .. '"' or command, system.windows and "rb" or "r")
  if not pipe then return "", 1 end
  local output = pipe:read("a") or ""
  local _, _, code = pipe:close()
  return output, code or 0
end

local ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local function base64(text)
  local result = text:gsub("..?.?", function(group)
    local a, b, c = group:byte(1, 3)
    local value = a << 16 | (b or 0) << 8 | (c or 0)
    local letters = ""
    for i = 0, #group do
      local index = (value >> (18 - 6 * i) & 63) + 1
      letters = letters .. ALPHABET:sub(index, index)
    end
    return letters .. ("="):rep(3 - #group)
  end)
  return result
end

-- Encoded, so no quote of the script is lost on the way.
function system.powershell(script)
  local encoded = base64((script:gsub(".", "%0\0")))
  return (system.run(('"%s\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand %s 2>NUL'):format(root, encoded)))
end

-- math.random is not good enough for a key.
function system.random_bytes(count)
  local bytes = ""
  if system.windows then
    local hex = system.powershell(("$b = New-Object byte[] %d; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [BitConverter]::ToString($b)"):format(count))
    for pair in hex:gmatch("%x%x") do bytes = bytes .. string.char(tonumber(pair, 16)) end
  else
    local file = io.open("/dev/urandom", "rb")
    if file then
      bytes = file:read(count) or ""
      file:close()
    end
  end
  assert(#bytes == count, "This computer did not give random numbers.")
  return bytes
end

-- Returns the status, the headers and the body; or nil, the message and the exit code of curl.
function system.post(url, body, pins, https_only)
  -- The request goes in a file and not in the command, where other programs could read it.
  local path = os.tmpname()
  if system.windows and not path:match("^%a:") then path = (os.getenv("TEMP") or ".") .. "\\" .. path:match("[^\\]+$") end
  local file = assert(io.open(path, "wb"))
  local options = {
    'url = "' .. url .. '"', 'data = "' .. body .. '"', 'user-agent = "CCLicenses-Lua/1.0"',
    "silent", "show-error", 'stderr = "-"', "include", "max-time = 15", 'proto = "' .. (https_only and "=https" or "=http") .. '"',
  }
  if #pins > 0 then options[#options + 1] = 'pinnedpubkey = "sha256//' .. table.concat(pins, ";sha256//") .. '"' end
  file:write(table.concat(options, "\n"), "\n")
  file:close()
  local output, code = system.run(('"%s" -q -K "%s"'):format(curl, path))
  os.remove(path)
  if code ~= 0 then return nil, (output:gsub("%s+$", "")), code end

  local headers, status = {}, 0
  -- There can be more than one block, for example when there is a proxy.
  while output:find("^HTTP/") do
    local head, rest = output:match("^(.-)\r?\n\r?\n(.*)$")
    status, headers, output = tonumber(head:match("^HTTP/%S+ (%d+)")), {}, rest
    for name, value in head:gmatch("\n([^:\r\n]+):%s*([^\r\n]*)") do headers[name:lower()] = value end
  end
  return status, headers, output
end

return system
