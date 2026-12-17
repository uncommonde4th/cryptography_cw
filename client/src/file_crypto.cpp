#include "file_crypto.hpp"

#include <cctype>
#include <sodium.h>
#include <sstream>
#include <stdexcept>

#include "crypto/random.hpp"

namespace client {
namespace {

using crypto::bytes;

constexpr std::size_t salt_size = 16, block_size = 16, check_size = 8,
                      delta_size = 8, chunk_size = 4096;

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

bytes read_exact(std::istream &in, std::size_t size) {
  bytes data(size);
  if (size && !in.read(reinterpret_cast<char *>(data.data()), size))
    throw std::runtime_error("Файл повреждён или изменился при чтении");
  return data;
}

void write_bytes(std::ostream &out, const bytes &data) {
  if (!data.empty() &&
      !out.write(reinterpret_cast<const char *>(data.data()), data.size()))
    throw std::runtime_error("Ошибка записи файла");
}

bool finished(std::istream &in) {
  in.peek();
  if (in.bad() || (in.fail() && !in.eof()))
    throw std::runtime_error("Ошибка чтения файла");
  return in.eof();
}

void require_valid(bool valid) {
  if (!valid)
    throw std::runtime_error("Файл повреждён или имеет неизвестный формат");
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

// CWF4 stores a big-endian uint64 length and a single padded ciphertext.
void encrypt_file(std::istream &in, std::ostream &out, std::uint64_t size,
                  const std::string &key, const encryption_settings &settings) {
  auto salt = crypto::random_bytes(salt_size);
  auto derived = derive(key, salt, settings.key_size);
  auto iv = crypto::random_bytes(block_size);
  auto delta =
      settings.mode == crypto::mode_kind::random_delta ? settings.delta : 1;
  crypto::cipher_context context(crypto::make_cipher(settings.algorithm),
                                 derived.key, settings.mode, settings.padding,
                                 iv, {delta});
  write_bytes(out,
              {'C', 'W', 'F', '4', std::uint8_t(settings.algorithm),
               std::uint8_t(settings.key_size), std::uint8_t(settings.mode),
               std::uint8_t(settings.padding)});
  write_bytes(out, salt);
  write_bytes(out, derived.check);
  write_bytes(out, iv);
  write_bytes(out, u64_to_bytes(size));
  write_bytes(out, u64_to_bytes(delta));
  while (size >= chunk_size) {
    write_bytes(out,
                context.transform_blocks(read_exact(in, chunk_size), true));
    size -= chunk_size;
  }
  auto tail = read_exact(in, size);
  require_valid(finished(in));
  write_bytes(out, context.encrypt(tail));
}

void decrypt_file(std::istream &in, std::ostream &out, const std::string &key) {
  auto header = read_exact(in, 8);
  const auto version = header[3];
  require_valid(header[0] == 'C' && header[1] == 'W' && header[2] == 'F' &&
                version >= '1' && version <= '4' && header[4] <= 1 &&
                valid_key_size(header[5]) && header[6] <= 6 && header[7] <= 3);
  const auto algorithm = crypto::algorithm(header[4]);
  const auto mode = crypto::mode_kind(header[6]);
  const auto padding = crypto::padding_kind(header[7]);
  const auto derived = derive(key, read_exact(in, salt_size), header[5]);
  auto verify = [&] {
    auto check = read_exact(in, check_size);
    if (sodium_memcmp(derived.check.data(), check.data(), check_size))
      throw std::runtime_error("Неверный ключ");
  };
  if (version != '1')
    verify();
  auto number = [&](unsigned width) {
    return bytes_to_u64(read_exact(in, width));
  };
  bool first = true;
  do {
    std::uint64_t length = 0;
    if (version == '2') {
      length = number(4);
      require_valid(length <= chunk_size && (first || length));
    }
    auto iv = read_exact(in, block_size);
    if (version >= '3')
      length = number(version == '3' ? 4 : 8);
    auto delta = number(8);
    auto zeros = version == '4' ? block_size - length % block_size : number(1);
    require_valid(zeros <= block_size);
    if (version == '1')
      verify();
    crypto::cipher_context context(crypto::make_cipher(algorithm), derived.key,
                                   mode, padding, iv, {delta});
    auto unpad = crypto::make_padding(padding);
    std::uint64_t total = 0, index = 0;
    std::unique_ptr<crypto::symmetric_cipher> legacy_counter;
    if (version != '4' && mode == crypto::mode_kind::random_delta) {
      legacy_counter = crypto::make_cipher(algorithm);
      legacy_counter->set_key(derived.key);
    }
    auto process = [&](bytes data, bool last) {
      require_valid(!data.empty() && data.size() % block_size == 0);
      bytes plain;
      if (legacy_counter) {
        // CWF1–3 truncated the offset before adding it to the IV.
        plain.reserve(data.size());
        for (size_t i = 0; i < data.size(); i += block_size) {
          auto counter = crypto::advance_counter(iv, index++ * delta, 1);
          auto mask = legacy_counter->encrypt_block(counter);
          for (std::size_t j = 0; j < block_size; ++j)
            plain.push_back(data[i + j] ^ mask[j]);
        }
      } else
        plain = context.transform_blocks(data, false);
      if (last)
        plain = unpad->unpad(std::move(plain), block_size, zeros);
      total += plain.size();
      write_bytes(out, plain);
    };
    if (version == '4') {
      auto remaining = length;
      while (remaining >= chunk_size) {
        process(read_exact(in, chunk_size), false);
        remaining -= chunk_size;
      }
      process(read_exact(in, encrypted_chunk_size(remaining)), true);
    } else if (version == '3') {
      auto count = number(4);
      require_valid(count > 0);
      while (count--) {
        auto size = number(4);
        require_valid(size <= chunk_size);
        process(read_exact(in, size), count == 0);
      }
    } else if (version == '2') {
      process(read_exact(in, encrypted_chunk_size(length)), true);
    } else {
      bool last = false;
      do {
        bytes data(chunk_size);
        in.read(reinterpret_cast<char *>(data.data()), chunk_size);
        require_valid(!in.bad());
        data.resize(in.gcount());
        last = in.eof() || finished(in);
        process(std::move(data), last);
      } while (!last);
    }
    require_valid(version == '1' || total == length);
    first = false;
  } while (version == '2' && !finished(in));
  require_valid(finished(in));
}

bytes encrypt_file(const bytes &plain, const std::string &key,
                   const encryption_settings &settings) {
  std::istringstream in(std::string(plain.begin(), plain.end()));
  std::ostringstream out;
  encrypt_file(in, out, plain.size(), key, settings);
  const auto data = out.view();
  return {data.begin(), data.end()};
}

bytes decrypt_file(const bytes &packed, const std::string &key) {
  std::istringstream in(std::string(packed.begin(), packed.end()));
  std::ostringstream out;
  decrypt_file(in, out, key);
  const auto data = out.view();
  return {data.begin(), data.end()};
}
} // namespace client
