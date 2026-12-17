#include "crypto/cipher_context.hpp"

#include <stdexcept>
#include <vector>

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
                               mode_kind mode, padding_kind padding,
                               std::optional<bytes> iv,
                               std::vector<std::uint64_t> extra_params)
    : cipher_(std::move(cipher)), padding_(make_padding(padding)),
      padding_kind_(padding), kind_(mode) {
  if (!cipher_) {
    throw std::invalid_argument("context: cipher is missing");
  }
  cipher_->set_key(key);

  const auto size = cipher_->block_size();
  if (size == 0 || size > 255) {
    throw std::invalid_argument("context: unsupported block size");
  }
  if (mode != mode_kind::ecb) {
    if (!iv || iv->size() != size) {
      throw std::invalid_argument("context: iv of block size is required");
    }
    iv_ = std::move(*iv);
  }
  if (mode == mode_kind::random_delta) {
    if (extra_params.empty()) {
      throw std::invalid_argument("context: random delta requires delta");
    }
    delta_ = extra_params.front();
  }
  mode_ = make_mode(mode, delta_);
}

bytes cipher_context::encrypt(std::span<const std::uint8_t> data) const {
  auto padded =
      padding_->pad(bytes(data.begin(), data.end()), cipher_->block_size());
  if (padding_kind_ == padding_kind::zeros) {
    zeros_padding_length_ = padded.size() - data.size();
  }
  return mode_->encrypt(*cipher_, iv_, padded);
}

bytes cipher_context::decrypt(std::span<const std::uint8_t> data) const {
  if (data.empty()) {
    return {};
  }
  if (data.size() % cipher_->block_size() != 0) {
    throw std::invalid_argument("context: invalid ciphertext size");
  }
  return padding_->unpad(mode_->decrypt(*cipher_, iv_, data),
                         cipher_->block_size(), zeros_padding_length_);
}

bytes cipher_context::transform_blocks(std::span<const std::uint8_t> data,
                                       bool encrypting) {
  if (data.empty())
    return {};
  const auto size = cipher_->block_size();
  if (data.size() % size)
    throw std::invalid_argument("Incomplete block");
  auto out = encrypting ? mode_->encrypt(*cipher_, iv_, data)
                        : mode_->decrypt(*cipher_, iv_, data);
  switch (kind_) {
  case mode_kind::ecb:
    break;
  case mode_kind::cbc:
  case mode_kind::cfb: {
    const auto last =
        (encrypting ? std::span<const std::uint8_t>(out) : data).last(size);
    iv_.assign(last.begin(), last.end());
    break;
  }
  case mode_kind::pcbc:
  case mode_kind::ofb:
    // PCBC feedback and the last OFB keystream block both equal P xor C.
    for (std::size_t i = 0; i < size; ++i)
      iv_[i] = data.last(size)[i] ^ out[out.size() - size + i];
    break;
  case mode_kind::ctr:
  case mode_kind::random_delta:
    iv_ = advance_counter(iv_, data.size() / size,
                          kind_ == mode_kind::ctr ? 1 : delta_);
    break;
  }
  return out;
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
