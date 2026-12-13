#pragma once

#include "crypto/symmetric_cipher.hpp"

namespace crypto {

class twofish final : public symmetric_cipher {
public:
  std::size_t block_size() const override;
  void set_key(std::span<const std::uint8_t> key) override;
  bytes encrypt_block(std::span<const std::uint8_t> block) const override;
  bytes decrypt_block(std::span<const std::uint8_t> block) const override;
};

} // namespace crypto
