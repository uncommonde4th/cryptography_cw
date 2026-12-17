#pragma once

#include <memory>

#include "crypto/options.hpp"
#include "crypto/symmetric_cipher.hpp"

namespace crypto {

class padding {
public:
  virtual ~padding() = default;

  virtual bytes pad(bytes data, std::size_t block_size) const = 0;
  virtual bytes unpad(bytes data, std::size_t block_size,
                      std::size_t added) const = 0;
};

std::unique_ptr<padding> make_padding(padding_kind kind);

} // namespace crypto
