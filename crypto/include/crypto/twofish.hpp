#pragma once

#include "crypto/symmetric_cipher.hpp"
#include <cstdint>

namespace crypto {

class twofish final : public symmetric_cipher {
public:
  std::size_t block_size() const override;
  void set_key(std::span<const std::uint8_t> key) override;
  bytes encrypt_block(std::span<const std::uint8_t> block) const override;
  bytes decrypt_block(std::span<const std::uint8_t> block) const override;

private:
  std::array<std::uint32_t, 40> round_keys_{};
  // S-box хранятся в обратном порядке от k-1 до 0
  std::array<std::uint32_t, 4> sbox_keys_{};
  std::size_t key_words_ = 0;
  bool key_set_ = false;
};

} // namespace crypto
