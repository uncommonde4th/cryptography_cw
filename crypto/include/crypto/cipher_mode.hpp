#pragma once

#include <memory>
#include <span>

#include "crypto/options.hpp"
#include "crypto/symmetric_cipher.hpp"

namespace crypto {

class cipher_mode {
public:
  virtual ~cipher_mode() = default;

  virtual bytes encrypt(const symmetric_cipher &cipher,
                        std::span<const std::uint8_t> iv,
                        std::span<const std::uint8_t> data) const = 0;
  virtual bytes decrypt(const symmetric_cipher &cipher,
                        std::span<const std::uint8_t> iv,
                        std::span<const std::uint8_t> data) const = 0;
};

std::unique_ptr<cipher_mode> make_mode(mode_kind kind,
                                       std::span<const std::uint8_t> delta);

} // namespace crypto
