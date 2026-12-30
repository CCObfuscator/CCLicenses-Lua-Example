-- SHA-256 and SHA-512 (FIPS 180-4) with the 64-bit integers of Lua 5.3 and newer.

local K = {
  0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
  0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
  0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
  0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
  0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
  0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
  0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
  0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
  0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
  0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
  0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
  0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
  0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
  0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
  0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
  0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
  0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
  0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
  0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
  0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}
local START = {
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

local function rotate(value, bits, size) return value >> bits | value << (size - bits) end

local function hash(text, size)
  local wide = size == 64
  local rounds, block, mask = wide and 80 or 64, size * 2, wide and -1 or 0xffffffff
  local word = wide and ">I8" or ">I4"
  -- SHA-256 uses the upper half of the constants of SHA-512.
  local shift = wide and 0 or 32
  local a1, a2, a3, b1, b2, b3 = 28, 34, 39, 14, 18, 41
  local c1, c2, c3, d1, d2, d3 = 1, 8, 7, 19, 61, 6
  if not wide then
    a1, a2, a3, b1, b2, b3 = 2, 13, 22, 6, 11, 25
    c1, c2, c3, d1, d2, d3 = 7, 18, 3, 17, 19, 10
  end

  local state = {}
  for i = 1, 8 do state[i] = START[i] >> shift end
  local zeros = (block - (#text + 1 + size // 4) % block) % block
  text = text .. "\128" .. ("\0"):rep(zeros + size // 4 - 8) .. (">I8"):pack(#text * 8)

  local w = {}
  for position = 1, #text, block do
    for i = 1, 16 do w[i] = word:unpack(text, position + (i - 1) * (size // 8)) end
    for i = 17, rounds do
      local x, y = w[i - 15], w[i - 2]
      local s0 = rotate(x, c1, size) ~ rotate(x, c2, size) ~ x >> c3
      local s1 = rotate(y, d1, size) ~ rotate(y, d2, size) ~ y >> d3
      w[i] = w[i - 16] + (s0 & mask) + w[i - 7] + (s1 & mask) & mask
    end
    local a, b, c, d, e, f, g, h = table.unpack(state)
    for i = 1, rounds do
      local s1 = rotate(e, b1, size) ~ rotate(e, b2, size) ~ rotate(e, b3, size)
      local t1 = h + (s1 & mask) + (e & f ~ ~e & g & mask) + (K[i] >> shift) + w[i]
      local s0 = rotate(a, a1, size) ~ rotate(a, a2, size) ~ rotate(a, a3, size)
      local t2 = (s0 & mask) + (a & b ~ a & c ~ b & c)
      h, g, f, e, d, c, b, a = g, f, e, d + t1 & mask, c, b, a, t1 + t2 & mask
    end
    for i, value in ipairs({ a, b, c, d, e, f, g, h }) do state[i] = state[i] + value & mask end
  end
  return (">" .. word:sub(2):rep(8)):pack(table.unpack(state))
end

local function to_hex(bytes) return (bytes:gsub(".", function(char) return ("%02x"):format(char:byte()) end)) end

return {
  to_hex = to_hex,
  from_hex = function(hex) return (hex:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end)) end,
  sha512 = function(text) return hash(text, 64) end,
  sha256 = function(text) return hash(text, 32) end,
  sha256_hex = function(text) return to_hex(hash(text, 32)) end,
}
