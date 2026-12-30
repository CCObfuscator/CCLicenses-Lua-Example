-- Ed25519 signatures (RFC 8032) in plain Lua, following the public domain code of TweetNaCl.
-- A number of the field is a table of 16 limbs of 16 bits; a point is a table of 4 numbers.

local sha2 = require("cclicenses.sha2")

local D = { 0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203 }
local D2 = { 0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406 }
local SQRT_M1 = { 0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83 }
local BASE_X = { 0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169 }
local BASE_Y = { 0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 }
-- The order of the group, byte by byte.
local L = { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10 }

local function number(value) return { value, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } end

local function carry(a)
  for i = 1, 16 do
    local over = a[i] // 65536
    a[i] = a[i] - over * 65536
    if i < 16 then a[i + 1] = a[i + 1] + over else a[1] = a[1] + 38 * over end
  end
end

local function add(a, b)
  local result = {}
  for i = 1, 16 do result[i] = a[i] + b[i] end
  return result
end

local function subtract(a, b)
  local result = {}
  for i = 1, 16 do result[i] = a[i] - b[i] end
  return result
end

local function multiply(a, b)
  local result = {}
  for i = 1, 31 do result[i] = 0 end
  for i = 1, 16 do
    local limb = a[i]
    for j = 1, 16 do result[i + j - 1] = result[i + j - 1] + limb * b[j] end
  end
  for i = 1, 15 do result[i] = result[i] + 38 * result[i + 16] end
  for i = 17, 31 do result[i] = nil end
  carry(result)
  carry(result)
  return result
end

-- a ^ (2^bits - skipped): the two exponents that are needed, for 1/a and for square roots.
local function power(a, bits, skipped)
  local result = a
  for i = bits, 0, -1 do
    result = multiply(result, result)
    if not skipped[i] then result = multiply(result, a) end
  end
  return result
end
local function invert(a) return power(a, 253, { [2] = true, [4] = true }) end

local function pack(a)
  local t = { table.unpack(a) }
  carry(t) carry(t) carry(t)
  for _ = 1, 2 do
    local m = { t[1] - 0xffed }
    for i = 2, 16 do
      m[i] = t[i] - (i == 16 and 0x7fff or 0xffff) - (m[i - 1] < 0 and 1 or 0)
      m[i - 1] = m[i - 1] & 0xffff
    end
    if m[16] >= 0 then t = m end
  end
  return ("<" .. ("I2"):rep(16)):pack(table.unpack(t))
end

local function add_points(p, q)
  local a = multiply(subtract(p[2], p[1]), subtract(q[2], q[1]))
  local b = multiply(add(p[1], p[2]), add(q[1], q[2]))
  local c = multiply(multiply(p[4], q[4]), D2)
  local d = multiply(p[3], q[3])
  d = add(d, d)
  local e, f, g, h = subtract(b, a), subtract(d, c), add(d, c), add(b, a)
  return { multiply(e, f), multiply(h, g), multiply(g, f), multiply(e, h) }
end

local function scale(point, scalar)
  local result, other = { number(0), number(1), number(1), number(0) }, point
  for i = 255, 0, -1 do
    if scalar[i // 8 + 1] >> (i & 7) & 1 == 1 then
      result, other = add_points(result, other), add_points(other, other)
    else
      other, result = add_points(other, result), add_points(result, result)
    end
  end
  return result
end

local function scale_base(scalar) return scale({ BASE_X, BASE_Y, number(1), multiply(BASE_X, BASE_Y) }, scalar) end

local function pack_point(point)
  local inverse = invert(point[3])
  local x, y = pack(multiply(point[1], inverse)), pack(multiply(point[2], inverse))
  return y:sub(1, 31) .. string.char(y:byte(32) ~ (x:byte(1) & 1) << 7)
end

-- The point with the opposite sign, or nil if the bytes are not a point.
local function unpack_negative(bytes)
  local y = { ("<" .. ("I2"):rep(16)):unpack(bytes) }
  y[17] = nil
  y[16] = y[16] & 0x7fff
  local y2 = multiply(y, y)
  local top, bottom = subtract(y2, number(1)), add(multiply(y2, D), number(1))
  local bottom2 = multiply(bottom, bottom)
  local bottom6 = multiply(multiply(bottom2, bottom2), bottom2)
  local x = power(multiply(multiply(bottom6, top), bottom), 250, { [1] = true })
  x = multiply(multiply(multiply(multiply(x, top), bottom), bottom), bottom)
  if pack(multiply(multiply(x, x), bottom)) ~= pack(top) then x = multiply(x, SQRT_M1) end
  if pack(multiply(multiply(x, x), bottom)) ~= pack(top) then return nil end
  if pack(x):byte(1) & 1 == bytes:byte(32) >> 7 then x = subtract(number(0), x) end
  return { x, y, number(1), multiply(x, y) }
end

-- 64 bytes modulo the order of the group.
local function reduce(x)
  for i = 64, 33, -1 do
    local over = 0
    for j = i - 32, i - 13 do
      x[j] = x[j] + over - 16 * x[i] * L[j - i + 33]
      over = (x[j] + 128) // 256
      x[j] = x[j] - over * 256
    end
    x[i - 12] = x[i - 12] + over
    x[i] = 0
  end
  local over, top = 0, x[32] // 16
  for j = 1, 32 do
    x[j] = x[j] + over - top * L[j]
    over = x[j] // 256
    x[j] = x[j] & 255
  end
  for j = 1, 32 do x[j] = x[j] - over * L[j] end
  local result = {}
  for i = 1, 32 do
    x[i + 1] = x[i + 1] + x[i] // 256
    result[i] = x[i] & 255
  end
  return result
end

local function hash_to_scalar(text) return reduce({ sha2.sha512(text):byte(1, 64) }) end

local Ed25519 = {}

-- seed: 32 random bytes. Returns the key pair used by sign().
function Ed25519.key_pair(seed)
  local hash = sha2.sha512(seed)
  local scalar = { hash:byte(1, 32) }
  scalar[1] = scalar[1] & 248
  scalar[32] = scalar[32] & 127 | 64
  return { scalar = scalar, prefix = hash:sub(33), public = pack_point(scale_base(scalar)) }
end

function Ed25519.sign(message, pair)
  local r = hash_to_scalar(pair.prefix .. message)
  local point = pack_point(scale_base(r))
  local h = hash_to_scalar(point .. pair.public .. message)
  local sum = {}
  for i = 1, 64 do sum[i] = r[i] or 0 end
  for i = 1, 32 do
    for j = 1, 32 do sum[i + j - 1] = sum[i + j - 1] + h[i] * pair.scalar[j] end
  end
  return point .. string.char(table.unpack(reduce(sum)))
end

function Ed25519.verify(signature, message, public)
  local key = #signature == 64 and #public == 32 and unpack_negative(public)
  if not key then return false end
  local h = hash_to_scalar(signature:sub(1, 32) .. public .. message)
  return pack_point(add_points(scale(key, h), scale_base({ signature:byte(33, 64) }))) == signature:sub(1, 32)
end

return Ed25519
