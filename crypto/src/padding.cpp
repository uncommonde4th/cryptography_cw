#include "crypto/padding.hpp"

#include <algorithm>
#include <stdexcept>

#include "crypto/random.hpp"

namespace crypto {
namespace {

std::size_t padding_length(std::size_t size, std::size_t block_size) {
  return block_size - size % block_size;
}

std::size_t read_length(const bytes &data, std::size_t block_size) {
  const std::size_t length = data.back();
  if (length == 0 || length > block_size || length > data.size()) {
    throw std::runtime_error("padding: invalid padding length");
  }
  return length;
}

class zeros_padding final : public padding {
public:
  bytes pad(bytes data, std::size_t block_size) const override {
    data.resize(data.size() + padding_length(data.size(), block_size), 0);
    return data;
  }

  bytes unpad(bytes data, std::size_t block_size,
              std::size_t added) const override {
    if (added != 0) {
      if (added > data.size() ||
          !std::all_of(data.end() - static_cast<std::ptrdiff_t>(added),
                       data.end(),
                       [](std::uint8_t value) { return value == 0; })) {
        throw std::runtime_error("padding: invalid Zeros padding");
      }
      data.resize(data.size() - added);
      return data;
    }
    std::size_t removed = 0;
    while (!data.empty() && data.back() == 0 && removed < block_size) {
      data.pop_back();
      ++removed;
    }
    return data;
  }
};

class ansi_x923_padding final : public padding {
public:
  bytes pad(bytes data, std::size_t block_size) const override {
    const auto length = padding_length(data.size(), block_size);
    data.resize(data.size() + length - 1, 0);
    data.push_back(static_cast<std::uint8_t>(length));
    return data;
  }

  bytes unpad(bytes data, std::size_t block_size, std::size_t) const override {
    if (data.empty()) {
      return data;
    }
    const auto length = read_length(data, block_size);
    const auto begin = data.end() - static_cast<std::ptrdiff_t>(length);
    if (!std::all_of(begin, data.end() - 1,
                     [](std::uint8_t value) { return value == 0; })) {
      throw std::runtime_error("padding: invalid ANSI X.923 padding");
    }
    data.resize(data.size() - length);
    return data;
  }
};

class pkcs7_padding final : public padding {
public:
  bytes pad(bytes data, std::size_t block_size) const override {
    const auto length = padding_length(data.size(), block_size);
    data.insert(data.end(), length, static_cast<std::uint8_t>(length));
    return data;
  }

  bytes unpad(bytes data, std::size_t block_size, std::size_t) const override {
    if (data.empty()) {
      return data;
    }
    const auto length = read_length(data, block_size);
    const auto begin = data.end() - static_cast<std::ptrdiff_t>(length);
    if (!std::all_of(begin, data.end(), [length](std::uint8_t value) {
          return value == length;
        })) {
      throw std::runtime_error("padding: invalid PKCS7 padding");
    }
    data.resize(data.size() - length);
    return data;
  }
};

class iso_10126_padding final : public padding {
public:
  bytes pad(bytes data, std::size_t block_size) const override {
    const auto length = padding_length(data.size(), block_size);
    const auto noise = random_bytes(length - 1);
    data.insert(data.end(), noise.begin(), noise.end());
    data.push_back(static_cast<std::uint8_t>(length));
    return data;
  }

  bytes unpad(bytes data, std::size_t block_size, std::size_t) const override {
    if (data.empty()) {
      return data;
    }
    data.resize(data.size() - read_length(data, block_size));
    return data;
  }
};

} // namespace

std::unique_ptr<padding> make_padding(padding_kind kind) {
  switch (kind) {
  case padding_kind::zeros:
    return std::make_unique<zeros_padding>();
  case padding_kind::ansi_x923:
    return std::make_unique<ansi_x923_padding>();
  case padding_kind::pkcs7:
    return std::make_unique<pkcs7_padding>();
  case padding_kind::iso_10126:
    return std::make_unique<iso_10126_padding>();
  }
  throw std::invalid_argument("padding: unknown kind");
}

} // namespace crypto
