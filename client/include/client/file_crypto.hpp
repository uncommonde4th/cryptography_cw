#pragma once

#include <cstdint>
#include <iosfwd>
#include <string>

#include "crypto/cipher_context.hpp"

namespace client {

struct encryption_settings {
  crypto::algorithm algorithm = crypto::algorithm::serpent;
  std::size_t key_size = 32;
  crypto::mode_kind mode = crypto::mode_kind::cbc;
  crypto::padding_kind padding = crypto::padding_kind::pkcs7;
  std::uint64_t delta = 1;
};

std::string normalize_key_hex(const std::string &value,
                              std::size_t expected_key_size);

void encrypt_file(std::istream &in, std::ostream &out, std::uint64_t size,
                  const std::string &key, const encryption_settings &settings);
void decrypt_file(std::istream &in, std::ostream &out, const std::string &key);

crypto::bytes encrypt_file(const crypto::bytes &plain, const std::string &key,
                           const encryption_settings &settings);

crypto::bytes decrypt_file(const crypto::bytes &packed, const std::string &key);

} // namespace client
