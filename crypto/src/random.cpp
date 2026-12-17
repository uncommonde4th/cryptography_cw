#include "crypto/random.hpp"

#include <sodium.h>
#include <stdexcept>

namespace crypto {

bytes random_bytes(std::size_t count) {
  if (sodium_init() < 0)
    throw std::runtime_error("libsodium initialization failed");
  bytes result(count);
  if (count)
    randombytes_buf(result.data(), count);
  return result;
}

} // namespace crypto
