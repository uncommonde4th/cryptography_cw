#pragma once

#include <future>
#include <memory>
#include <span>

#include "crypto/cipher_mode.hpp"
#include "crypto/options.hpp"
#include "crypto/padding.hpp"
#include "crypto/symmetric_cipher.hpp"

namespace crypto {

std::unique_ptr<symmetric_cipher> make_cipher(algorithm kind);

class cipher_context {
public:
  cipher_context(std::unique_ptr<symmetric_cipher> cipher,
                 std::span<const std::uint8_t> key, mode_kind mode,
                 padding_kind padding, bytes iv = {}, bytes delta = {});

  bytes encrypt(std::span<const std::uint8_t> data) const;
  bytes decrypt(std::span<const std::uint8_t> data) const;

  std::future<bytes> encrypt_async(bytes data) const;
  std::future<bytes> decrypt_async(bytes data) const;

  const bytes &iv() const { return iv_; }
  const bytes &delta() const { return delta_; }

private:
  std::unique_ptr<symmetric_cipher> cipher_;
  std::unique_ptr<cipher_mode> mode_;
  std::unique_ptr<padding> padding_;
  bytes iv_;
  bytes delta_;
};

} // namespace crypto
