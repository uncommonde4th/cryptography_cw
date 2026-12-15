#include "crypto/serpent.hpp"

#include <array>
#include <stdexcept>

namespace crypto {
namespace {

constexpr std::uint32_t phi = 0x9e3779b9U;

constexpr std::array<std::array<std::uint8_t, 16>, 8> sboxes{
    {{{3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12}},
     {{15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4}},
     {{8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2}},
     {{0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14}},
     {{1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13}},
     {{15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1}},
     {{7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0}},
     {{1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6}}}};

constexpr std::uint32_t rotate_left(std::uint32_t value, unsigned count) {
  return (value << count) | (value >> (32U - count));
}

std::uint32_t load_le(const std::uint8_t *data) {
  return static_cast<std::uint32_t>(data[0]) |
         (static_cast<std::uint32_t>(data[1]) << 8U) |
         (static_cast<std::uint32_t>(data[2]) << 16U) |
         (static_cast<std::uint32_t>(data[3]) << 24U);
}

void apply_sbox(unsigned box, std::array<std::uint32_t, 4> &words) {
  std::array<std::uint32_t, 4> result{};
  for (unsigned bit = 0; bit < 32; ++bit) {
    const unsigned input =
        ((words[0] >> bit) & 1U) | (((words[1] >> bit) & 1U) << 1U) |
        (((words[2] >> bit) & 1U) << 2U) | (((words[3] >> bit) & 1U) << 3U);
    const unsigned output = sboxes[box][input];
    for (unsigned word = 0; word < 4; ++word) {
      result[word] |= ((output >> word) & 1U) << bit;
    }
  }
  words = result;
}

} // namespace

std::size_t serpent::block_size() const { return 16; }

void serpent::set_key(std::span<const std::uint8_t> key) {
  if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
    throw std::invalid_argument("serpent: key must contain 16, 24 or 32 bytes");
  }

  std::array<std::uint8_t, 32> padded{};
  for (std::size_t i = 0; i < key.size(); ++i) {
    padded[i] = key[i];
  }
  if (key.size() < padded.size()) {
    padded[key.size()] = 0x01;
  }

  std::array<std::uint32_t, 140> prekeys{};
  for (std::size_t i = 0; i < 8; ++i) {
    prekeys[i] = load_le(padded.data() + i * 4);
  }

  for (std::size_t i = 0; i < 132; ++i) {
    const std::uint32_t value = prekeys[i] ^ prekeys[i + 3] ^ prekeys[i + 5] ^
                                prekeys[i + 7] ^ phi ^
                                static_cast<std::uint32_t>(i);
    prekeys[i + 8] = rotate_left(value, 11);
  }

  for (unsigned round = 0; round < 33; ++round) {
    std::array<std::uint32_t, 4> words{
        prekeys[8 + round * 4], prekeys[9 + round * 4], prekeys[10 + round * 4],
        prekeys[11 + round * 4]};
    apply_sbox((3U - round) & 7U, words);
    round_keys_[round] = words;
  }

  key_set_ = true;
}

bytes serpent::encrypt_block(std::span<const std::uint8_t>) const {
  throw std::logic_error("serpent: encryption is not implemented yet");
}

bytes serpent::decrypt_block(std::span<const std::uint8_t>) const {
  throw std::logic_error("serpent: decryption is not implemented yet");
}

} // namespace crypto
