#include "file_crypto.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>

#include <sodium.h>

#include "crypto/random.hpp"

namespace client {
namespace {

using crypto::bytes;

constexpr std::array<std::uint8_t, 4> magic{'C', 'W', 'F', '1'};
constexpr std::size_t salt_size = 16;
constexpr std::size_t block_size = 16;
constexpr std::size_t check_size = 8;
constexpr std::size_t header_size =
    magic.size() + 4 + salt_size + 2 * block_size + check_size;

struct derived_key {
  bytes key;
  bytes check;
};

derived_key derive(const std::string &passphrase, const bytes &salt,
                   std::size_t key_size) {
  if (passphrase.empty()) {
    throw std::runtime_error("Ключ не задан");
  }
  if (sodium_init() < 0) {
    throw std::runtime_error("Не удалось инициализировать libsodium");
  }

  bytes material(key_size + check_size);
  if (crypto_pwhash(material.data(), material.size(), passphrase.data(),
                    passphrase.size(), salt.data(),
                    crypto_pwhash_OPSLIMIT_INTERACTIVE,
                    crypto_pwhash_MEMLIMIT_INTERACTIVE,
                    crypto_pwhash_ALG_ARGON2ID13) != 0) {
    throw std::runtime_error("Не хватает памяти для обработки ключа");
  }

  const auto split = material.begin() + static_cast<std::ptrdiff_t>(key_size);
  return {bytes(material.begin(), split), bytes(split, material.end())};
}

bool valid_key_size(std::size_t size) {
  return size == 16 || size == 24 || size == 32;
}

} // namespace

bytes encrypt_file(const bytes &plain, const std::string &key,
                   const encryption_settings &settings) {
  if (!valid_key_size(settings.key_size)) {
    throw std::invalid_argument("Недопустимый размер ключа");
  }

  const auto salt = crypto::random_bytes(salt_size);
  const auto derived = derive(key, salt, settings.key_size);
  const crypto::cipher_context context(crypto::make_cipher(settings.algorithm),
                                       derived.key, settings.mode,
                                       settings.padding);

  bytes packed(magic.begin(), magic.end());
  packed.push_back(static_cast<std::uint8_t>(settings.algorithm));
  packed.push_back(static_cast<std::uint8_t>(settings.key_size));
  packed.push_back(static_cast<std::uint8_t>(settings.mode));
  packed.push_back(static_cast<std::uint8_t>(settings.padding));
  packed.insert(packed.end(), salt.begin(), salt.end());
  packed.insert(packed.end(), context.iv().begin(), context.iv().end());
  packed.insert(packed.end(), context.delta().begin(), context.delta().end());
  packed.insert(packed.end(), derived.check.begin(), derived.check.end());

  const auto encrypted = context.encrypt(plain);
  packed.insert(packed.end(), encrypted.begin(), encrypted.end());
  return packed;
}

bytes decrypt_file(const bytes &packed, const std::string &key) {
  const bool recognized =
      packed.size() >= header_size &&
      std::equal(magic.begin(), magic.end(), packed.begin());
  if (!recognized) {
    throw std::runtime_error(
        "Файл не был зашифрован этим приложением или повреждён");
  }

  const auto algorithm = packed[4];
  const std::size_t key_size = packed[5];
  const auto mode = packed[6];
  const auto padding = packed[7];
  if (algorithm > static_cast<std::uint8_t>(crypto::algorithm::twofish) ||
      !valid_key_size(key_size) ||
      mode > static_cast<std::uint8_t>(crypto::mode_kind::random_delta) ||
      padding > static_cast<std::uint8_t>(crypto::padding_kind::iso_10126)) {
    throw std::runtime_error("Заголовок файла повреждён");
  }

  auto cursor = packed.begin() + static_cast<std::ptrdiff_t>(magic.size() + 4);
  const auto take = [&cursor](std::size_t size) {
    bytes part(cursor, cursor + static_cast<std::ptrdiff_t>(size));
    cursor += static_cast<std::ptrdiff_t>(size);
    return part;
  };
  const auto salt = take(salt_size);
  auto iv = take(block_size);
  auto delta = take(block_size);
  const auto check = take(check_size);

  const auto derived = derive(key, salt, key_size);
  if (sodium_memcmp(derived.check.data(), check.data(), check_size) != 0) {
    throw std::runtime_error("Неверный ключ");
  }

  try {
    const crypto::cipher_context context(
        crypto::make_cipher(static_cast<crypto::algorithm>(algorithm)),
        derived.key, static_cast<crypto::mode_kind>(mode),
        static_cast<crypto::padding_kind>(padding), std::move(iv),
        std::move(delta));
    return context.decrypt(bytes(cursor, packed.end()));
  } catch (const std::exception &) {
    throw std::runtime_error("Файл повреждён: не удалось расшифровать");
  }
}

} // namespace client
