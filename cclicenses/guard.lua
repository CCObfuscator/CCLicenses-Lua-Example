-- Signs in and keeps checking while the program runs, so a ban, a pause or the end of the license
-- takes effect in about a minute and not at the next start.
--
-- Call update() often, for example in each turn of your main loop. It only connects when it is time
-- to check again.

local ALLOWED_NETWORK_FAILURES = 5

local Guard = {}
Guard.__index = Guard

-- options: client, key, hwid, version, program_hash, check_every
function Guard.new(options)
  options.failures = 0
  return setmetatable(options, Guard)
end

local function last_expiry(data)
  local last = 0
  for _, subscription in ipairs(data.info.subscriptions) do last = math.max(last, tonumber(subscription.expiry)) end
  return last
end

-- Raises an error if the license is not valid or the server cannot be reached. Do not start without it.
function Guard:start()
  self.client:hello(self.version, self.program_hash)
  self.expires_at = last_expiry(self.client:license(self.key, self.hwid))
  self.client:register_device()
  self.next_check = os.time() + self.check_every
end

-- Raises an error when the program must stop working.
function Guard:update()
  if os.time() < self.next_check then return end
  self.next_check = os.time() + self.check_every
  local ok, result = pcall(self.client.check, self.client)
  if ok then
    self.expires_at = last_expiry(result)
  elseif result.kind == "denied" or result.kind == "network" then
    -- The session may just have ended. A new sign-in tells whether the license is still good.
    ok, result = pcall(self.start, self)
  end
  self.failures = ok and 0 or self.failures + 1
  if not ok and (result.kind ~= "network" or self.failures >= ALLOWED_NETWORK_FAILURES) then error(result, 0) end
end

return Guard
