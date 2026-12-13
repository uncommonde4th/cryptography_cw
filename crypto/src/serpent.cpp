#include "crypto/serpent.hpp"

#include <stdexcept>

namespace crypto {

std::size_t serpent::block_size() const { return 16; }

void serpent::set_key(std::span<const std::uint8_t>) {
  throw std::logic_error("serpent: set_key is not implemented");
}

bytes serpent::encrypt_block(std::span<const std::uint8_t>) const {
  throw std::logic_error("serpent: encrypt_block is not implemented");
}

bytes serpent::decrypt_block(std::span<const std::uint8_t>) const {
  throw std::logic_error("serpent: decrypt_block is not implemented");
}

} // namespace crypto
