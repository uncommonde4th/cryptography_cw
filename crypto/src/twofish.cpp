#include "crypto/twofish.hpp"

#include <stdexcept>

namespace crypto {

std::size_t twofish::block_size() const { return 16; }

void twofish::set_key(std::span<const std::uint8_t>) {
  throw std::logic_error("twofish: set_key is not implemented");
}

bytes twofish::encrypt_block(std::span<const std::uint8_t>) const {
  throw std::logic_error("twofish: encrypt_block is not implemented");
}

bytes twofish::decrypt_block(std::span<const std::uint8_t>) const {
  throw std::logic_error("twofish: decrypt_block is not implemented");
}

} // namespace crypto
