#include "crypto/twofish.hpp"

#include <array>
#include <stdexcept>

namespace crypto {
namespace {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;

constexpr u32 RHO = 0x01010101u;

constexpr std::array<std::array<u8, 16>, 4> Q0_T{
    {{{0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC,
       0xA, 0x4}},
     {{0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0,
       0x9, 0xD}},
     {{0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4,
       0x7, 0x1}},
     {{0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5,
       0xC, 0xA}}}};

constexpr std::array<std::array<u8, 16>, 4> Q1_T{
    {{{0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA,
       0xC, 0x5}},
     {{0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9,
       0x0, 0x8}},
     {{0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB,
       0x3, 0xF}},
     {{0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0,
       0x8, 0xA}}}};

constexpr u8 MDS[4][4] = {{0x01, 0xEF, 0x5B, 0x5B},
                          {0x5B, 0xEF, 0xEF, 0x01},
                          {0xEF, 0x5B, 0x01, 0xEF},
                          {0xEF, 0x01, 0xEF, 0x5B}};

constexpr u8 RS[4][8] = {{0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E},
                         {0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5},
                         {0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19},
                         {0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03}};

constexpr u8 ror4(u8 x) {
  return static_cast<u8>(((x >> 1) | (x << 3)) & 0x0F);
}

u8 q_perm(const std::array<std::array<u8, 16>, 4> &t, u8 x) {
  u8 a0 = x >> 4;
  u8 b0 = x & 0x0F;
  u8 a1 = a0 ^ b0;
  u8 b1 = a0 ^ ror4(b0) ^ ((a0 << 3) & 0x0F);
  u8 a2 = t[0][a1];
  u8 b2 = t[1][b1];
  u8 a3 = a2 ^ b2;
  u8 b3 = a2 ^ ror4(b2) ^ ((a2 << 3) & 0x0F);
  u8 a4 = t[2][a3];
  u8 b4 = t[3][b3];
  return static_cast<u8>((b4 << 4) | a4);
}

u8 q0(u8 x) { return q_perm(Q0_T, x); }
u8 q1(u8 x) { return q_perm(Q1_T, x); }

u8 gf_mul(u8 a, u8 b, u16 polynomial) {
  u16 result = 0;
  u16 x = a;
  while (b != 0) {
    if (b & 1)
      result ^= x;
    b >>= 1;
    x <<= 1;
    if (x & 0x100)
      x ^= polynomial;
  }
  return static_cast<u8>(result);
}

u32 load_le(const u8 *p) {
  return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) |
         (static_cast<u32>(p[2]) << 16) | (static_cast<u32>(p[3]) << 24);
}

void store_le(u8 *p, u32 x) {
  p[0] = static_cast<u8>(x);
  p[1] = static_cast<u8>(x >> 8);
  p[2] = static_cast<u8>(x >> 16);
  p[3] = static_cast<u8>(x >> 24);
}

constexpr u32 rotl32(u32 x, unsigned n) {
  return static_cast<u32>((x << n) | (x >> (32 - n)));
}

constexpr u32 rotr32(u32 x, unsigned n) {
  return static_cast<u32>((x >> n) | (x << (32 - n)));
}

u32 h_function(u32 x, const u32 *words, std::size_t k) {
  std::array<u8, 4> y{static_cast<u8>(x), static_cast<u8>(x >> 8),
                      static_cast<u8>(x >> 16), static_cast<u8>(x >> 24)};
  std::array<std::array<u8, 4>, 4> l{};
  for (std::size_t i = 0; i < k; ++i) {
    l[i] = {static_cast<u8>(words[i]), static_cast<u8>(words[i] >> 8),
            static_cast<u8>(words[i] >> 16), static_cast<u8>(words[i] >> 24)};
  }

  if (k == 4) {
    y[0] = q1(y[0]) ^ l[3][0];
    y[1] = q0(y[1]) ^ l[3][1];
    y[2] = q0(y[2]) ^ l[3][2];
    y[3] = q1(y[3]) ^ l[3][3];
  }
  if (k >= 3) {
    y[0] = q1(y[0]) ^ l[2][0];
    y[1] = q1(y[1]) ^ l[2][1];
    y[2] = q0(y[2]) ^ l[2][2];
    y[3] = q0(y[3]) ^ l[2][3];
  }

  y[0] = q1(q0(q0(y[0]) ^ l[1][0]) ^ l[0][0]);
  y[1] = q0(q0(q1(y[1]) ^ l[1][1]) ^ l[0][1]);
  y[2] = q1(q1(q0(y[2]) ^ l[1][2]) ^ l[0][2]);
  y[3] = q0(q1(q1(y[3]) ^ l[1][3]) ^ l[0][3]);

  std::array<u8, 4> z{};
  for (std::size_t row = 0; row < 4; ++row) {
    for (std::size_t col = 0; col < 4; ++col) {
      z[row] ^= gf_mul(MDS[row][col], y[col], 0x169);
    }
  }
  return static_cast<u32>(z[0]) | (static_cast<u32>(z[1]) << 8) |
         (static_cast<u32>(z[2]) << 16) | (static_cast<u32>(z[3]) << 24);
}

u32 g_function(u32 x, const std::array<u32, 4> &s, std::size_t k) {
  return h_function(x, s.data(), k);
}

} // namespace

std::size_t twofish::block_size() const { return 16; }

void twofish::set_key(std::span<const std::uint8_t> key) {
  if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
    throw std::invalid_argument("twofish: key must contain 16, 24 or 32 bytes");
  }

  key_words_ = key.size() / 8;
  key_set_ = false;

  std::array<u32, 8> m{};
  for (std::size_t i = 0; i < key.size() / 4; ++i) {
    m[i] = load_le(key.data() + 4 * i);
  }

  std::array<u32, 4> me{};
  std::array<u32, 4> mo{};
  for (std::size_t i = 0; i < key_words_; ++i) {
    me[i] = m[2 * i];
    mo[i] = m[2 * i + 1];
  }

  for (std::size_t i = 0; i < key_words_; ++i) {
    std::array<u8, 4> v{};
    for (std::size_t row = 0; row < 4; ++row) {
      for (std::size_t col = 0; col < 8; ++col) {
        v[row] ^= gf_mul(RS[row][col], key[8 * i + col], 0x14D);
      }
    }
    const u32 s = static_cast<u32>(v[0]) | (static_cast<u32>(v[1]) << 8) |
                  (static_cast<u32>(v[2]) << 16) |
                  (static_cast<u32>(v[3]) << 24);
    sbox_keys_[key_words_ - 1 - i] = s;
  }

  for (std::size_t i = 0; i < 20; ++i) {
    const u32 a =
        h_function(static_cast<u32>(2 * i) * RHO, me.data(), key_words_);
    const u32 b = rotl32(
        h_function(static_cast<u32>(2 * i + 1) * RHO, mo.data(), key_words_),
        8);
    round_keys_[2 * i] = a + b;
    round_keys_[2 * i + 1] = rotl32(a + 2 * b, 9);
  }

  key_set_ = true;
}

bytes twofish::encrypt_block(std::span<const std::uint8_t> block) const {
  if (!key_set_) {
    throw std::logic_error("twofish: key has not been set");
  }
  if (block.size() != 16) {
    throw std::invalid_argument("twofish: block must contain exactly 16 bytes");
  }

  std::array<u32, 4> r{};
  for (std::size_t i = 0; i < 4; ++i) {
    r[i] = load_le(block.data() + 4 * i) ^ round_keys_[i];
  }

  for (std::size_t round = 0; round < 16; ++round) {
    const u32 t0 = g_function(r[0], sbox_keys_, key_words_);
    const u32 t1 = g_function(rotl32(r[1], 8), sbox_keys_, key_words_);
    const u32 f0 = t0 + t1 + round_keys_[2 * round + 8];
    const u32 f1 = t0 + 2 * t1 + round_keys_[2 * round + 9];

    r = {rotr32(r[2] ^ f0, 1), rotl32(r[3], 1) ^ f1, r[0], r[1]};
  }

  bytes result(16);
  const std::array<u32, 4> c{r[2] ^ round_keys_[4], r[3] ^ round_keys_[5],
                             r[0] ^ round_keys_[6], r[1] ^ round_keys_[7]};
  for (std::size_t i = 0; i < 4; ++i) {
    store_le(result.data() + 4 * i, c[i]);
  }
  return result;
}

bytes twofish::decrypt_block(std::span<const std::uint8_t> block) const {
  if (!key_set_) {
    throw std::logic_error("twofish: key has not been set");
  }
  if (block.size() != 16) {
    throw std::invalid_argument("twofish: block must contain exactly 16 bytes");
  }

  const std::array<u32, 4> c{load_le(block.data()) ^ round_keys_[4],
                             load_le(block.data() + 4) ^ round_keys_[5],
                             load_le(block.data() + 8) ^ round_keys_[6],
                             load_le(block.data() + 12) ^ round_keys_[7]};

  std::array<u32, 4> r{c[2], c[3], c[0], c[1]};

  for (int round = 15; round >= 0; --round) {
    const u32 t0 = g_function(r[2], sbox_keys_, key_words_);
    const u32 t1 = g_function(rotl32(r[3], 8), sbox_keys_, key_words_);
    const u32 f0 = t0 + t1 + round_keys_[2 * round + 8];
    const u32 f1 = t0 + 2 * t1 + round_keys_[2 * round + 9];

    r = {r[2], r[3], rotl32(r[0], 1) ^ f0, rotr32(r[1] ^ f1, 1)};
  }

  bytes result(16);
  for (std::size_t i = 0; i < 4; ++i) {
    store_le(result.data() + 4 * i, r[i] ^ round_keys_[i]);
  }
  return result;
}

} // namespace crypto
