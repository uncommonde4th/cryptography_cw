#pragma once

#include <cstddef>

#include "crypto/symmetric_cipher.hpp"

namespace crypto {

bytes random_bytes(std::size_t count);

} // namespace crypto
