-- Reads JSON. Only for answers whose signature was already verified.

local ESCAPES = { b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }
local read_value

local function skip(text, position) return text:find("%S", position) or #text + 1 end

local function read_string(text, position)
  local parts = {}
  while true do
    local plain, stop, after = text:match('^([^"\\]*)(["\\])()', position)
    assert(plain, "text without an end")
    parts[#parts + 1] = plain
    if stop == '"' then return table.concat(parts), after end
    local letter = text:sub(after, after)
    if letter == "u" then
      local code = tonumber(text:match("^%x%x%x%x", after + 1), 16)
      position = after + 5
      if code >= 0xD800 and code < 0xDC00 then -- the other half comes next
        code = 0x10000 + (code - 0xD800 << 10) + tonumber(text:match("^\\u(%x%x%x%x)", position), 16) - 0xDC00
        position = position + 6
      end
      parts[#parts + 1] = utf8.char(code)
    else
      parts[#parts + 1] = ESCAPES[letter] or letter
      position = after + 1
    end
  end
end

local function read_items(text, position, closing, read_item)
  local result = {}
  position = skip(text, position)
  if text:sub(position, position) == closing then return result, position + 1 end
  while true do
    position = skip(text, read_item(result, position))
    local mark = text:sub(position, position)
    position = skip(text, position + 1)
    if mark == closing then return result, position end
    assert(mark == ",", "unexpected text")
  end
end

function read_value(text, position)
  local first = text:sub(position, position)
  if first == '"' then return read_string(text, position + 1) end
  if first == "[" then
    return read_items(text, position + 1, "]", function(list, start)
      local value, after = read_value(text, start)
      list[#list + 1] = value
      return after
    end)
  end
  if first == "{" then
    return read_items(text, position + 1, "}", function(object, start)
      local name, after = read_string(text, start + 1)
      after = skip(text, after)
      assert(text:sub(after, after) == ":", "unexpected text")
      object[name], after = read_value(text, skip(text, after + 1))
      return after
    end)
  end
  local word, after = text:match("^([%w%+%-%.]+)()", position)
  if word == "true" or word == "false" then return word == "true", after end
  if word == "null" then return nil, after end
  return assert(tonumber(word), "unexpected text"), after
end

return function(text) return (read_value(text, skip(text, 1))) end
