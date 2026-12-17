#include "file_crypto.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>

#include <sodium.h>

#include "crypto/random.hpp"

namespace client {
namespace {

using crypto::bytes;

constexpr std::array<std::uint8_t, 4> magic{'C', 'W', 'F', '2'};
constexpr std::array<std::uint8_t, 4> legacy_magic{'C', 'W', 'F', '1'};
constexpr std::size_t salt_size = 16;
constexpr std::size_t block_size = 16;
constexpr std::size_t check_size = 8;
constexpr std::size_t delta_size = 8;
constexpr std::size_t chunk_size = 4096;
constexpr std::size_t common_header_size =
    magic.size() + 4 + salt_size + check_size;
constexpr std::size_t legacy_header_size = legacy_magic.size() + 4 + salt_size +
                                           block_size + delta_size + 1 +
                                           check_size;
constexpr std::size_t chunk_header_size = 4 + block_size + delta_size + 1;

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

void append_u32(bytes &out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

std::uint32_t read_u32(const bytes &data, std::size_t &cursor) {
  if (data.size() - cursor < 4) {
    throw std::runtime_error("Заголовок чанка повреждён");
  }
  const auto value = (static_cast<std::uint32_t>(data[cursor]) << 24U) |
                     (static_cast<std::uint32_t>(data[cursor + 1]) << 16U) |
                     (static_cast<std::uint32_t>(data[cursor + 2]) << 8U) |
                     static_cast<std::uint32_t>(data[cursor + 3]);
  cursor += 4;
  return value;
}

std::uint64_t bytes_to_u64(const bytes &data) {
  std::uint64_t value = 0;
  for (const auto byte : data) {
    value = (value << 8U) | byte;
  }
  return value;
}

bytes u64_to_bytes(std::uint64_t value) {
  bytes result(delta_size);
  for (std::size_t i = 0; i < delta_size; ++i) {
    result[delta_size - 1 - i] = static_cast<std::uint8_t>(value & 0xFFU);
    value >>= 8U;
  }
  return result;
}

std::size_t encrypted_chunk_size(std::size_t plain_size) {
  return (plain_size / block_size + 1) * block_size;
}

bytes decrypt_legacy_file(const bytes &packed, const std::string &key) {
  if (packed.size() < legacy_header_size ||
      !std::equal(legacy_magic.begin(), legacy_magic.end(), packed.begin())) {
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

  std::size_t cursor = legacy_magic.size() + 4;
  const auto take = [&packed, &cursor](std::size_t size) {
    if (size > packed.size() - cursor) {
      throw std::runtime_error("Заголовок файла повреждён");
    }
    bytes part(packed.begin() + static_cast<std::ptrdiff_t>(cursor),
               packed.begin() + static_cast<std::ptrdiff_t>(cursor + size));
    cursor += size;
    return part;
  };
  const auto salt = take(salt_size);
  auto iv = take(block_size);
  const auto delta = bytes_to_u64(take(delta_size));
  const std::size_t zeros_length = take(1).front();
  const auto check = take(check_size);
  if (zeros_length > block_size) {
    throw std::runtime_error("Заголовок файла повреждён");
  }

  const auto derived = derive(key, salt, key_size);
  if (sodium_memcmp(derived.check.data(), check.data(), check_size) != 0) {
    throw std::runtime_error("Неверный ключ");
  }

  try {
    const crypto::cipher_context context(
        crypto::make_cipher(static_cast<crypto::algorithm>(algorithm)),
        derived.key, static_cast<crypto::mode_kind>(mode),
        static_cast<crypto::padding_kind>(padding), std::move(iv), {delta});
    context.restore_zeros_padding_length(zeros_length);
    return context.decrypt(bytes(
        packed.begin() + static_cast<std::ptrdiff_t>(cursor), packed.end()));
  } catch (const std::exception &) {
    throw std::runtime_error("Файл повреждён: не удалось расшифровать");
  }
}

} // namespace

bytes encrypt_file(const bytes &plain, const std::string &key,
                   const encryption_settings &settings) {
  if (!valid_key_size(settings.key_size)) {
    throw std::invalid_argument("Недопустимый размер ключа");
  }

  const auto salt = crypto::random_bytes(salt_size);
  const auto derived = derive(key, salt, settings.key_size);

  bytes packed(magic.begin(), magic.end());
  packed.push_back(static_cast<std::uint8_t>(settings.algorithm));
  packed.push_back(static_cast<std::uint8_t>(settings.key_size));
  packed.push_back(static_cast<std::uint8_t>(settings.mode));
  packed.push_back(static_cast<std::uint8_t>(settings.padding));
  packed.insert(packed.end(), salt.begin(), salt.end());
  packed.insert(packed.end(), derived.check.begin(), derived.check.end());

  const std::size_t chunk_count =
      plain.empty() ? 1 : (plain.size() + chunk_size - 1) / chunk_size;
  for (std::size_t index = 0; index < chunk_count; ++index) {
    const std::size_t offset = index * chunk_size;
    const std::size_t length =
        plain.empty() ? 0 : std::min(chunk_size, plain.size() - offset);
    const auto iv = crypto::random_bytes(block_size);
    const auto delta_bytes = crypto::random_bytes(delta_size);
    const auto delta = bytes_to_u64(delta_bytes);

    const crypto::cipher_context context(
        crypto::make_cipher(settings.algorithm), derived.key, settings.mode,
        settings.padding, iv, {delta});
    const auto encrypted = context.encrypt(
        std::span<const std::uint8_t>(plain).subspan(offset, length));

    append_u32(packed, static_cast<std::uint32_t>(length));
    packed.insert(packed.end(), iv.begin(), iv.end());
    packed.insert(packed.end(), delta_bytes.begin(), delta_bytes.end());
    packed.push_back(static_cast<std::uint8_t>(context.zeros_padding_length()));
    packed.insert(packed.end(), encrypted.begin(), encrypted.end());
  }

  return packed;
}

bytes decrypt_file(const bytes &packed, const std::string &key) {
  if (packed.size() >= legacy_magic.size() &&
      std::equal(legacy_magic.begin(), legacy_magic.end(), packed.begin())) {
    return decrypt_legacy_file(packed, key);
  }

  const bool recognized =
      packed.size() >= common_header_size &&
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

  std::size_t cursor = magic.size() + 4;
  const auto take = [&packed, &cursor](std::size_t size) {
    if (size > packed.size() - cursor) {
      throw std::runtime_error("Файл повреждён: неполные данные чанка");
    }
    bytes part(packed.begin() + static_cast<std::ptrdiff_t>(cursor),
               packed.begin() + static_cast<std::ptrdiff_t>(cursor + size));
    cursor += size;
    return part;
  };

  const auto salt = take(salt_size);
  const auto check = take(check_size);
  const auto derived = derive(key, salt, key_size);
  if (sodium_memcmp(derived.check.data(), check.data(), check_size) != 0) {
    throw std::runtime_error("Неверный ключ");
  }

  bytes plain;
  bool first_chunk = true;
  while (cursor < packed.size()) {
    if (packed.size() - cursor < chunk_header_size) {
      throw std::runtime_error("Файл повреждён: заголовок чанка неполный");
    }

    const auto plain_length = read_u32(packed, cursor);
    if (plain_length > chunk_size || (!first_chunk && plain_length == 0)) {
      throw std::runtime_error("Файл повреждён: недопустимый размер чанка");
    }

    auto iv = take(block_size);
    const auto delta = bytes_to_u64(take(delta_size));
    const std::size_t zeros_length = take(1).front();
    if (zeros_length > block_size) {
      throw std::runtime_error("Файл повреждён: неверная длина набивки");
    }

    const auto cipher_length = encrypted_chunk_size(plain_length);
    const auto encrypted = take(cipher_length);

    try {
      const crypto::cipher_context context(
          crypto::make_cipher(static_cast<crypto::algorithm>(algorithm)),
          derived.key, static_cast<crypto::mode_kind>(mode),
          static_cast<crypto::padding_kind>(padding), std::move(iv), {delta});
      context.restore_zeros_padding_length(zeros_length);
      auto chunk = context.decrypt(encrypted);
      if (chunk.size() != plain_length) {
        throw std::runtime_error("Неверная длина расшифрованного чанка");
      }
      plain.insert(plain.end(), chunk.begin(), chunk.end());
    } catch (const std::exception &) {
      throw std::runtime_error("Файл повреждён: не удалось расшифровать");
    }

    first_chunk = false;
  }

  if (first_chunk) {
    throw std::runtime_error("Файл повреждён: отсутствуют чанки");
  }
  return plain;
}

} // namespace client
