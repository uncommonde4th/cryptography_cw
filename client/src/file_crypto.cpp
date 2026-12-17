#include "file_crypto.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <exception>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

#include <sodium.h>

#include "crypto/random.hpp"

namespace client {
namespace {

using crypto::bytes;

constexpr std::array<std::uint8_t, 4> magic{'C', 'W', 'F', '3'};
constexpr std::array<std::uint8_t, 4> v2_magic{'C', 'W', 'F', '2'};
constexpr std::array<std::uint8_t, 4> legacy_magic{'C', 'W', 'F', '1'};
constexpr std::size_t salt_size = 16;
constexpr std::size_t block_size = 16;
constexpr std::size_t check_size = 8;
constexpr std::size_t delta_size = 8;
constexpr std::size_t chunk_size = 4096;
constexpr std::size_t common_header_size =
    v2_magic.size() + 4 + salt_size + check_size;
constexpr std::size_t legacy_header_size = legacy_magic.size() + 4 + salt_size +
                                           block_size + delta_size + 1 +
                                           check_size;
constexpr std::size_t chunk_header_size = 4 + block_size + delta_size + 1;

template <class body_type>
void parallel_for_chunks(std::size_t count, body_type body) {
  const auto available = std::max(1U, std::thread::hardware_concurrency());
  const std::size_t workers = std::min<std::size_t>(available, count);
  if (workers <= 1) {
    for (std::size_t i = 0; i < count; ++i)
      body(i);
    return;
  }

  std::atomic_size_t next{0};
  std::exception_ptr failure;
  std::mutex failure_mutex;
  {
    std::vector<std::jthread> threads;
    threads.reserve(workers);
    for (std::size_t worker = 0; worker < workers; ++worker) {
      threads.emplace_back([&] {
        while (true) {
          const auto index = next.fetch_add(1, std::memory_order_relaxed);
          if (index >= count)
            break;
          try {
            body(index);
          } catch (...) {
            std::lock_guard lock(failure_mutex);
            if (!failure)
              failure = std::current_exception();
            break;
          }
        }
      });
    }
  }
  if (failure)
    std::rethrow_exception(failure);
}

struct derived_key {
  bytes key;
  bytes check;
};

bytes parse_key_hex(const std::string &value, std::size_t key_size) {
  const std::string normalized = normalize_key_hex(value, key_size);
  bytes result(key_size);

  const auto hex_value = [](unsigned char ch) -> std::uint8_t {
    if (ch >= '0' && ch <= '9')
      return static_cast<std::uint8_t>(ch - '0');
    if (ch >= 'a' && ch <= 'f')
      return static_cast<std::uint8_t>(ch - 'a' + 10);
    return static_cast<std::uint8_t>(ch - 'A' + 10);
  };

  for (std::size_t i = 0; i < key_size; ++i) {
    result[i] = static_cast<std::uint8_t>(
        (hex_value(static_cast<unsigned char>(normalized[i * 2])) << 4U) |
        hex_value(static_cast<unsigned char>(normalized[i * 2 + 1])));
  }
  return result;
}

derived_key derive(const std::string &key_hex, const bytes &salt,
                   std::size_t key_size) {
  if (sodium_init() < 0) {
    throw std::runtime_error("Не удалось инициализировать libsodium");
  }

  auto key = parse_key_hex(key_hex, key_size);

  bytes check(check_size);
  if (crypto_generichash(check.data(), check.size(), salt.data(), salt.size(),
                         key.data(), key.size()) != 0) {
    sodium_memzero(key.data(), key.size());
    throw std::runtime_error("Не удалось проверить ключ");
  }

  return {std::move(key), std::move(check)};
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

std::string normalize_key_hex(const std::string &value,
                              std::size_t expected_key_size) {
  if (expected_key_size != 16 && expected_key_size != 24 &&
      expected_key_size != 32) {
    throw std::invalid_argument(
        "Допустимые размеры ключа: 128, 192 или 256 бит");
  }

  std::string normalized;
  normalized.reserve(value.size());
  for (unsigned char ch : value) {
    if (std::isspace(ch) || ch == '-') {
      continue;
    }
    normalized.push_back(static_cast<char>(ch));
  }

  if (normalized.size() >= 2 && normalized[0] == '0' &&
      (normalized[1] == 'x' || normalized[1] == 'X')) {
    normalized.erase(0, 2);
  }

  const std::size_t expected_hex_length = expected_key_size * 2;
  if (normalized.size() != expected_hex_length) {
    throw std::invalid_argument(
        "Для ключа " + std::to_string(expected_key_size * 8) +
        " бит требуется " + std::to_string(expected_hex_length) +
        " HEX-символов; получено: " + std::to_string(normalized.size()));
  }

  for (unsigned char ch : normalized) {
    if (!std::isxdigit(ch)) {
      throw std::invalid_argument(
          "Ключ должен содержать только шестнадцатеричные символы 0-9 и A-F");
    }
  }

  return normalized;
}

bytes encrypt_file(const bytes &plain, const std::string &key,
                   const encryption_settings &settings) {
  if (!valid_key_size(settings.key_size)) {
    throw std::invalid_argument("Недопустимый размер ключа");
  }
  if (plain.size() > std::numeric_limits<std::uint32_t>::max()) {
    throw std::invalid_argument("Файл слишком большой для текущего формата");
  }
  if (settings.mode == crypto::mode_kind::random_delta && settings.delta == 0) {
    throw std::invalid_argument(
        "Delta для Random Delta должна быть больше нуля");
  }

  const auto salt = crypto::random_bytes(salt_size);
  const auto derived = derive(key, salt, settings.key_size);
  auto iv = crypto::random_bytes(block_size);
  const std::uint64_t delta =
      settings.mode == crypto::mode_kind::random_delta ? settings.delta : 1;

  // Режим применяется ко всему файлу целиком. Границы чанков здесь только
  // границы хранения: состояние CBC/PCBC/CFB/OFB/CTR не сбрасывается.
  const crypto::cipher_context context(crypto::make_cipher(settings.algorithm),
                                       derived.key, settings.mode,
                                       settings.padding, iv, {delta});
  const bytes ciphertext = context.encrypt(plain);

  bytes packed(magic.begin(), magic.end());
  packed.push_back(static_cast<std::uint8_t>(settings.algorithm));
  packed.push_back(static_cast<std::uint8_t>(settings.key_size));
  packed.push_back(static_cast<std::uint8_t>(settings.mode));
  packed.push_back(static_cast<std::uint8_t>(settings.padding));
  packed.insert(packed.end(), salt.begin(), salt.end());
  packed.insert(packed.end(), derived.check.begin(), derived.check.end());
  packed.insert(packed.end(), iv.begin(), iv.end());
  append_u32(packed, static_cast<std::uint32_t>(plain.size()));
  packed.insert(packed.end(), delta_size, 0);
  const auto delta_bytes = u64_to_bytes(delta);
  std::copy(delta_bytes.begin(), delta_bytes.end(), packed.end() - delta_size);
  packed.push_back(static_cast<std::uint8_t>(context.zeros_padding_length()));

  const std::size_t chunk_count = std::max<std::size_t>(
      1, (ciphertext.size() + chunk_size - 1) / chunk_size);
  if (chunk_count > std::numeric_limits<std::uint32_t>::max()) {
    throw std::invalid_argument("Слишком много чанков для текущего формата");
  }
  append_u32(packed, static_cast<std::uint32_t>(chunk_count));
  for (std::size_t i = 0; i < chunk_count; ++i) {
    const std::size_t offset = i * chunk_size;
    const std::size_t length =
        offset < ciphertext.size()
            ? std::min(chunk_size, ciphertext.size() - offset)
            : 0;
    append_u32(packed, static_cast<std::uint32_t>(length));
    packed.insert(
        packed.end(), ciphertext.begin() + static_cast<std::ptrdiff_t>(offset),
        ciphertext.begin() + static_cast<std::ptrdiff_t>(offset + length));
  }
  return packed;
}

static bytes decrypt_v2_file(const bytes &packed, const std::string &key) {
  if (packed.size() >= legacy_magic.size() &&
      std::equal(legacy_magic.begin(), legacy_magic.end(), packed.begin())) {
    return decrypt_legacy_file(packed, key);
  }

  const bool recognized =
      packed.size() >= common_header_size &&
      std::equal(v2_magic.begin(), v2_magic.end(), packed.begin());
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

  std::size_t cursor = v2_magic.size() + 4;
  const auto take = [&packed, &cursor](std::size_t size) {
    if (cursor > packed.size() || size > packed.size() - cursor) {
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

  struct encrypted_chunk {
    std::uint32_t plain_length = 0;
    bytes iv;
    std::uint64_t delta = 0;
    std::size_t zeros_length = 0;
    bytes data;
  };
  std::vector<encrypted_chunk> chunks;
  bool first_chunk = true;
  while (cursor < packed.size()) {
    if (packed.size() - cursor < chunk_header_size) {
      throw std::runtime_error("Файл повреждён: заголовок чанка неполный");
    }
    encrypted_chunk chunk;
    chunk.plain_length = read_u32(packed, cursor);
    if (chunk.plain_length > chunk_size ||
        (!first_chunk && chunk.plain_length == 0)) {
      throw std::runtime_error("Файл повреждён: недопустимый размер чанка");
    }
    chunk.iv = take(block_size);
    chunk.delta = bytes_to_u64(take(delta_size));
    chunk.zeros_length = take(1).front();
    if (chunk.zeros_length > block_size) {
      throw std::runtime_error("Файл повреждён: неверная длина набивки");
    }
    chunk.data = take(encrypted_chunk_size(chunk.plain_length));
    chunks.push_back(std::move(chunk));
    first_chunk = false;
  }
  if (chunks.empty())
    throw std::runtime_error("Файл повреждён: отсутствуют чанки");

  std::vector<bytes> decrypted(chunks.size());
  parallel_for_chunks(chunks.size(), [&](std::size_t index) {
    const auto &chunk = chunks[index];
    const crypto::cipher_context context(
        crypto::make_cipher(static_cast<crypto::algorithm>(algorithm)),
        derived.key, static_cast<crypto::mode_kind>(mode),
        static_cast<crypto::padding_kind>(padding), chunk.iv, {chunk.delta});
    context.restore_zeros_padding_length(chunk.zeros_length);
    auto result = context.decrypt(chunk.data);
    if (result.size() != chunk.plain_length)
      throw std::runtime_error("Неверная длина расшифрованного чанка");
    decrypted[index] = std::move(result);
  });

  bytes plain;
  std::size_t total_size = 0;
  for (const auto &chunk : decrypted)
    total_size += chunk.size();
  plain.reserve(total_size);
  for (const auto &chunk : decrypted)
    plain.insert(plain.end(), chunk.begin(), chunk.end());
  return plain;
}

bytes decrypt_file(const bytes &packed, const std::string &key) {
  if (packed.size() >= legacy_magic.size() &&
      std::equal(legacy_magic.begin(), legacy_magic.end(), packed.begin())) {
    return decrypt_legacy_file(packed, key);
  }
  if (packed.size() >= v2_magic.size() &&
      std::equal(v2_magic.begin(), v2_magic.end(), packed.begin())) {
    return decrypt_v2_file(packed, key);
  }
  if (packed.size() < magic.size() + 4 + salt_size + check_size + block_size +
                          4 + delta_size + 1 + 4 ||
      !std::equal(magic.begin(), magic.end(), packed.begin())) {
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
    if (cursor > packed.size() || size > packed.size() - cursor)
      throw std::runtime_error("Файл повреждён: неполные данные");
    bytes part(packed.begin() + static_cast<std::ptrdiff_t>(cursor),
               packed.begin() + static_cast<std::ptrdiff_t>(cursor + size));
    cursor += size;
    return part;
  };

  const auto salt = take(salt_size);
  const auto check = take(check_size);
  const auto iv = take(block_size);
  std::size_t length_cursor = cursor;
  const std::uint32_t plain_length = read_u32(packed, length_cursor);
  cursor = length_cursor;
  const auto delta_bytes = take(delta_size);
  const auto delta = bytes_to_u64(delta_bytes);
  const std::size_t zeros_length = take(1).front();
  std::size_t count_cursor = cursor;
  const std::uint32_t chunk_count = read_u32(packed, count_cursor);
  cursor = count_cursor;
  if (zeros_length > block_size || chunk_count == 0 ||
      chunk_count > (packed.size() / 4) + 1) {
    throw std::runtime_error("Заголовок файла повреждён");
  }

  const auto derived = derive(key, salt, key_size);
  if (sodium_memcmp(derived.check.data(), check.data(), check_size) != 0)
    throw std::runtime_error("Неверный ключ");

  bytes ciphertext;
  for (std::uint32_t i = 0; i < chunk_count; ++i) {
    std::size_t chunk_cursor = cursor;
    const std::uint32_t length = read_u32(packed, chunk_cursor);
    cursor = chunk_cursor;
    if (length == 0 || length > chunk_size || length % block_size != 0 ||
        length > packed.size() - cursor) {
      throw std::runtime_error("Файл повреждён: неверный размер чанка");
    }
    const auto part = take(length);
    ciphertext.insert(ciphertext.end(), part.begin(), part.end());
  }
  if (cursor != packed.size() || ciphertext.empty())
    throw std::runtime_error("Файл повреждён: неверное количество чанков");

  const crypto::cipher_context context(
      crypto::make_cipher(static_cast<crypto::algorithm>(algorithm)),
      derived.key, static_cast<crypto::mode_kind>(mode),
      static_cast<crypto::padding_kind>(padding), iv, {delta});
  context.restore_zeros_padding_length(zeros_length);
  auto plain = context.decrypt(ciphertext);
  if (plain.size() != plain_length)
    throw std::runtime_error("Файл повреждён: неверная длина данных");
  return plain;
}

} // namespace client
