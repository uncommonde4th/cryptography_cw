#pragma once

#include "crypto/symmetric_cipher.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace crypto {

class serpent final : public symmetric_cipher {
public:
  std::size_t block_size() const override;
  void set_key(std::span<const std::uint8_t> key) override;
  bytes encrypt_block(std::span<const std::uint8_t> block) const override;
  bytes decrypt_block(std::span<const std::uint8_t> block) const override;

private:
  std::array<std::array<std::uint32_t, 4>, 33> round_keys_{};
  bool key_set_ = false;
};

} // namespace crypto
