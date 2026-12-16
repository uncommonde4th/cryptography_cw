#include "crypto/cipher_mode.hpp"

#include <algorithm>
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

void add_to(bytes &value, span addend) {
  unsigned carry = 0;
  for (std::size_t i = value.size(); i-- > 0;) {
    const unsigned sum = value[i] + addend[i] + carry;
    value[i] = static_cast<std::uint8_t>(sum);
    carry = sum >> 8U;
  }
}

bytes advance(span base, span step, std::uint64_t count) {
  bytes result(base.begin(), base.end());
  bytes addend(step.begin(), step.end());
  for (; count != 0; count >>= 1U) {
    if (count & 1U) {
      add_to(result, addend);
    }
    add_to(addend, addend);
  }
  return result;
}

std::size_t block_count(const symmetric_cipher &cipher, span iv, span data) {
  const auto size = cipher.block_size();
  if (iv.size() != size || data.size() % size != 0) {
    throw std::invalid_argument("mode: invalid iv or data size");
  }
  return data.size() / size;
}

class ecb final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return run(cipher, iv, data, true);
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return run(cipher, iv, data, false);
  }

private:
  static bytes run(const symmetric_cipher &cipher, span iv, span data,
                   bool forward) {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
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

class ctr final : public cipher_mode {
public:
  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    bytes one(size, 0);
    one.back() = 1;
    bytes out(data.size());
    parallel_for(count, [&](std::size_t begin, std::size_t end) {
      auto counter = advance(iv, one, begin);
      for (std::size_t i = begin; i < end; ++i) {
        store(
            out, i,
            xor_blocks(block_at(data, i, size), cipher.encrypt_block(counter)));
        add_to(counter, one);
      }
    });
    return out;
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return encrypt(cipher, iv, data);
  }
};

class random_delta final : public cipher_mode {
public:
  explicit random_delta(span delta) : delta_(delta.begin(), delta.end()) {}

  bytes encrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return run(cipher, iv, data, true);
  }

  bytes decrypt(const symmetric_cipher &cipher, span iv,
                span data) const override {
    return run(cipher, iv, data, false);
  }

private:
  bytes run(const symmetric_cipher &cipher, span iv, span data,
            bool forward) const {
    const auto size = cipher.block_size();
    const auto count = block_count(cipher, iv, data);
    if (delta_.size() != size) {
      throw std::invalid_argument("random delta: invalid delta size");
    }
    bytes out(data.size());
    parallel_for(count, [&](std::size_t begin, std::size_t end) {
      auto shift = advance(iv, delta_, begin);
      for (std::size_t i = begin; i < end; ++i) {
        const auto block = block_at(data, i, size);
        store(out, i,
              forward ? cipher.encrypt_block(xor_blocks(block, shift))
                      : xor_blocks(cipher.decrypt_block(block), shift));
        add_to(shift, delta_);
      }
    });
    return out;
  }

  bytes delta_;
};

} // namespace

std::unique_ptr<cipher_mode> make_mode(mode_kind kind, span delta) {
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
    return std::make_unique<ctr>();
  case mode_kind::random_delta:
    return std::make_unique<random_delta>(delta);
  }
  throw std::invalid_argument("mode: unknown kind");
}

} // namespace crypto
