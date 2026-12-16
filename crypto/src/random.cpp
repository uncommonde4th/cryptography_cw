#include "crypto/random.hpp"

#include <random>

namespace crypto {

bytes random_bytes(std::size_t count) {
  std::random_device device;
  bytes result(count);
  for (auto &value : result) {
    value = static_cast<std::uint8_t>(device());
  }
  return result;
}

} // namespace crypto
