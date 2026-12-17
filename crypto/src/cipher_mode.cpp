#include "crypto/cipher_mode.hpp"

#include <algorithm>
#include <boost/multiprecision/cpp_int.hpp>
#include <stdexcept>

#include "parallel.hpp"

namespace crypto {
namespace {

using span = std::span<const std::uint8_t>;

span block_at(span data, std::size_t index, std::size_t size) {
  return data.subspan(index * size, size);
}

void store(bytes &out, std::size_t index, const bytes &block) {
  std::copy(block.begin(), block.end(), out.begin() + index * block.size());
}

bytes xor_blocks(span left, span right) {
  bytes result(left.size());
  for (std::size_t i = 0; i < result.size(); ++i) {
    result[i] = left[i] ^ right[i];
  }
  return result;
}

using boost::multiprecision::uint128_t;
bytes make_counter(span iv, uint128_t offset) {
  bytes counter(iv.begin(), iv.end());
  unsigned carry = 0;
  for (std::size_t i = 0; i < counter.size(); ++i) {
    const std::size_t position = counter.size() - 1 - i;
    const unsigned add =
        i < 16 ? static_cast<unsigned>((offset >> (8 * i)) & 0xFFU) : 0U;
    const unsigned sum = counter[position] + add + carry;
    counter[position] = static_cast<std::uint8_t>(sum & 0xFFU);
    carry = sum >> 8U;
  }
  return counter;
}

std::size_t block_count(const symmetric_cipher &cipher, span data) {
  if (data.size() % cipher.block_size() != 0) {
    throw std::invalid_argument("mode: data size is not a multiple of block");
  }
  return data.size() / cipher.block_size();
}

std::size_t block_count(const symmetric_cipher &cipher, span iv, span data) {
  if (iv.size() != cipher.block_size()) {
    throw std::invalid_argument("mode: iv must have the block size");
  }
  return block_count(cipher, data);
}

class ecb final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span,
                span data) const override {
    return run(cipher, data, true);
  }

  bytes decrypt(const symmetric_cipher &cipher, span,
                span data) const override {
    return run(cipher, data, false);
  }

private:
  static bytes run(const symmetric_cipher &cipher, span data, bool forward) {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, data);
    bytes out(data.size());
    parallel_for(count, [&](std::size_t begin, std::size_t end) {
      for (std::size_t i = begin; i < end; ++i) {
        const auto block = block_at(data, i, size);
        store(out, i,
              forward ? cipher.encrypt_block(block)
                      : cipher.decrypt_block(block));
      }
    });
    return out;
  }
};

class cbc final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    bytes previous(iv.begin(), iv.end());
    for (std::size_t i = 0; i < count; ++i) {
      previous =
          cipher.encrypt_block(xor_blocks(block_at(data, i, size), previous));
      store(out, i, previous);
    }
    return out;
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    parallel_for(count, [&](std::size_t begin, std::size_t end) {
      for (std::size_t i = begin; i < end; ++i) {
        const auto previous = i == 0 ? iv : block_at(data, i - 1, size);
        store(out, i,
              xor_blocks(cipher.decrypt_block(block_at(data, i, size)),
                         previous));
      }
    });
    return out;
  }
};

class pcbc final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    bytes mix(iv.begin(), iv.end());
    for (std::size_t i = 0; i < count; ++i) {
      const auto plain = block_at(data, i, size);
      const auto encrypted = cipher.encrypt_block(xor_blocks(plain, mix));
      store(out, i, encrypted);
      mix = xor_blocks(plain, encrypted);
    }
    return out;
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    bytes mix(iv.begin(), iv.end());
    for (std::size_t i = 0; i < count; ++i) {
      const auto encrypted = block_at(data, i, size);
      const auto plain = xor_blocks(cipher.decrypt_block(encrypted), mix);
      store(out, i, plain);
      mix = xor_blocks(plain, encrypted);
    }
    return out;
  }
};

class cfb final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    bytes previous(iv.begin(), iv.end());
    for (std::size_t i = 0; i < count; ++i) {
      previous =
          xor_blocks(block_at(data, i, size), cipher.encrypt_block(previous));
      store(out, i, previous);
    }
    return out;
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    parallel_for(count, [&](std::size_t begin, std::size_t end) {
      for (std::size_t i = begin; i < end; ++i) {
        const auto previous = i == 0 ? iv : block_at(data, i - 1, size);
        store(out, i,
              xor_blocks(block_at(data, i, size),
                         cipher.encrypt_block(previous)));
      }
    });
    return out;
  }
};

class ofb final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    bytes stream(iv.begin(), iv.end());
    for (std::size_t i = 0; i < count; ++i) {
      stream = cipher.encrypt_block(stream);
      store(out, i, xor_blocks(block_at(data, i, size), stream));
    }
    return out;
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return encrypt(cipher, iv, data);
  }
};

class counter_mode final : public cipher_mode {
public:
  explicit counter_mode(std::uint64_t step) : step_(step) {}

  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes out(data.size());
    parallel_for(count, [&](std::size_t begin, std::size_t end) {
      for (std::size_t i = begin; i < end; ++i) {
        const auto counter = make_counter(iv, uint128_t(i) * step_);
        store(
            out, i,
            xor_blocks(block_at(data, i, size), cipher.encrypt_block(counter)));
      }
    });
    return out;
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return encrypt(cipher, iv, data);
  }

private:
  std::uint64_t step_;
};

} // namespace

bytes advance_counter(span iv, std::uint64_t blocks, std::uint64_t step) {
  return make_counter(iv, uint128_t(blocks) * step);
}

std::unique_ptr<cipher_mode> make_mode(mode_kind kind, std::uint64_t delta) {
  switch (kind) {
  case mode_kind::ecb:
    return std::make_unique<ecb>();
  case mode_kind::cbc:
    return std::make_unique<cbc>();
  case mode_kind::pcbc:
    return std::make_unique<pcbc>();
  case mode_kind::cfb:
    return std::make_unique<cfb>();
  case mode_kind::ofb:
    return std::make_unique<ofb>();
  case mode_kind::ctr:
    return std::make_unique<counter_mode>(1);
  case mode_kind::random_delta:
    if (!delta)
      throw std::invalid_argument("Random Delta: zero step");
    return std::make_unique<counter_mode>(delta);
  }
  throw std::invalid_argument("mode: unknown kind");
}

} // namespace crypto
