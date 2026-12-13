#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace crypto {

using bytes = std::vector<std::uint8_t>;

class symmetric_cipher {
public:
  virtual ~symmetric_cipher() = default;

  virtual std::size_t block_size() const = 0;
  virtual void set_key(std::span<const std::uint8_t> key) = 0;
  virtual bytes encrypt_block(std::span<const std::uint8_t> block) const = 0;
  virtual bytes decrypt_block(std::span<const std::uint8_t> block) const = 0;
};

} // namespace crypto
