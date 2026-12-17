#pragma once

#include <atomic>
#include <future>
#include <memory>
#include <optional>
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
                 padding_kind padding, std::optional<bytes> iv = std::nullopt,
                 std::vector<std::uint64_t> extra_params = {});

  bytes encrypt(std::span<const std::uint8_t> data) const;
  bytes decrypt(std::span<const std::uint8_t> data) const;

  // Process whole blocks without padding, advancing the feedback register.
  bytes transform_blocks(std::span<const std::uint8_t> data, bool encrypting);

  std::future<bytes> encrypt_async(bytes data) const;
  std::future<bytes> decrypt_async(bytes data) const;

  const bytes &iv() const { return iv_; }
  std::uint64_t delta() const { return delta_; }

  std::size_t zeros_padding_length() const { return zeros_padding_length_; }
  void restore_zeros_padding_length(std::size_t length) const {
    zeros_padding_length_ = length;
  }

private:
  std::unique_ptr<symmetric_cipher> cipher_;
  std::unique_ptr<cipher_mode> mode_;
  std::unique_ptr<padding> padding_;
  padding_kind padding_kind_;
  mode_kind kind_;
  bytes iv_;
  std::uint64_t delta_ = 0;
  mutable std::atomic<std::size_t> zeros_padding_length_{0};
};

} // namespace crypto
