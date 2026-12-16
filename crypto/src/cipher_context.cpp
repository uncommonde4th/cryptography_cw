#include "crypto/cipher_context.hpp"

#include <stdexcept>

#include "crypto/random.hpp"
#include "crypto/serpent.hpp"
#include "crypto/twofish.hpp"

namespace crypto {

std::unique_ptr<symmetric_cipher> make_cipher(algorithm kind) {
  switch (kind) {
  case algorithm::serpent:
    return std::make_unique<serpent>();
  case algorithm::twofish:
    return std::make_unique<twofish>();
  }
  throw std::invalid_argument("cipher: unknown algorithm");
}

cipher_context::cipher_context(std::unique_ptr<symmetric_cipher> cipher,
                               std::span<const std::uint8_t> key,
                               mode_kind mode, padding_kind padding, bytes iv,
                               bytes delta)
    : cipher_(std::move(cipher)), padding_(make_padding(padding)),
      iv_(std::move(iv)), delta_(std::move(delta)) {
  if (!cipher_) {
    throw std::invalid_argument("context: cipher is missing");
  }
  const auto size = cipher_->block_size();
  if (iv_.empty()) {
    iv_ = random_bytes(size);
  }
  if (delta_.empty()) {
    delta_ = random_bytes(size);
  }
  if (iv_.size() != size || delta_.size() != size) {
    throw std::invalid_argument("context: iv and delta must match block size");
  }
  cipher_->set_key(key);
  mode_ = make_mode(mode, delta_);
}

bytes cipher_context::encrypt(std::span<const std::uint8_t> data) const {
  auto padded =
      padding_->pad(bytes(data.begin(), data.end()), cipher_->block_size());
  return mode_->encrypt(*cipher_, iv_, padded);
}

bytes cipher_context::decrypt(std::span<const std::uint8_t> data) const {
  if (data.size() % cipher_->block_size() != 0) {
    throw std::invalid_argument("context: invalid ciphertext size");
  }
  return padding_->unpad(mode_->decrypt(*cipher_, iv_, data),
                         cipher_->block_size());
}

std::future<bytes> cipher_context::encrypt_async(bytes data) const {
  return std::async(std::launch::async,
                    [this, data = std::move(data)] { return encrypt(data); });
}

std::future<bytes> cipher_context::decrypt_async(bytes data) const {
  return std::async(std::launch::async,
                    [this, data = std::move(data)] { return decrypt(data); });
}

} // namespace crypto
