#include "file_crypto.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sodium.h>
#include <sstream>

namespace {
using namespace crypto;
using namespace client;
const std::string key(64, '0');
void check(bool value) {
  if (!value)
    throw std::runtime_error("check failed");
}
void rejects(auto call) {
  try {
    call();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error("Invalid input accepted");
}

// Zero keys and zero plaintext, cross-checked with GNU Nettle.
void vectors() {
  const char *expected[] = {
      "3620b17ae6a993d09618b8768266bae9", "a583ef976a292b406bbd5dc8256b0442",
      "49672ba898d98df95019180445491089", "9f589f5cf6122c32b6bfec2f2ae8c35a",
      "efa71f788965bd4453f860178fc19101", "57ff739d4dc92c1bd7fc01700cc8216f"};
  int i = 0;
  for (auto a : {algorithm::serpent, algorithm::twofish})
    for (int n : {16, 24, 32}) {
      auto cipher = make_cipher(a);
      cipher->set_key(bytes(n));
      auto actual = cipher->encrypt_block(bytes(16));
      char hex[33];
      sodium_bin2hex(hex, sizeof hex, actual.data(), actual.size());
      std::cerr << n * 8 << " " << hex << "\n";
      check(std::string(hex) == expected[i++]);
      check(cipher->decrypt_block(actual) == bytes(16));
    }
}

void delta() {
  rejects([] { make_mode(mode_kind::random_delta, 0); });
  for (auto params : {std::vector<uint64_t>{}, std::vector<uint64_t>{0}})
    rejects([&] {
      cipher_context c(make_cipher(algorithm::serpent), bytes(16),
                       mode_kind::random_delta, padding_kind::pkcs7, bytes(16),
                       params);
    });
  check(advance_counter(bytes(16, 255), 1, 1) == bytes(16));
  bytes expected(16, 255);
  std::fill_n(expected.begin(), 7, 0);
  expected[7] = 1;
  expected[15] = 254;
  check(advance_counter(bytes(16), 2, UINT64_MAX) == expected);
  auto cipher = make_cipher(algorithm::twofish);
  cipher->set_key(bytes(16));
  auto data = make_mode(mode_kind::random_delta, UINT64_MAX)
                  ->encrypt(*cipher, bytes(16), bytes(48));
  check(bytes(data.begin() + 32, data.end()) ==
        cipher->encrypt_block(expected));
  check(make_mode(mode_kind::random_delta, 1)
            ->encrypt(*cipher, bytes(16), bytes(48)) ==
        make_mode(mode_kind::ctr, 0)->encrypt(*cipher, bytes(16), bytes(48)));
}

void files() {
  for (auto a : {algorithm::serpent, algorithm::twofish})
    for (int m = 0; m < 7; ++m)
      for (int p = 0; p < 4; ++p)
        for (int n : {0, 1, 15, 16, 17, 4095, 4096, 4097, 8209}) {
          encryption_settings settings{a, 32, mode_kind(m), padding_kind(p),
                                       UINT64_MAX};
          bytes input(n);
          for (int i = 1; i < n; ++i)
            input[i - 1] = i * 37;
          auto packed = encrypt_file(input, key, settings);
          check(decrypt_file(packed, key) == input);
          bytes iv(packed.begin() + 32, packed.begin() + 48);
          cipher_context context(make_cipher(a), bytes(32), settings.mode,
                                 settings.padding, iv, {UINT64_MAX});
          auto raw = make_padding(settings.padding)
                         ->unpad(context.transform_blocks(
                                     std::span(packed).subspan(64), false),
                                 16, 16 - n % 16);
          check(raw == input);
        }
}

void invalid() {
  auto data = encrypt_file(bytes(4097), key, {});
  rejects([&] { decrypt_file(data, std::string(64, '1')); });
  rejects([&] { decrypt_file(data, "00"); });
  data.push_back(1);
  rejects([&] { decrypt_file(data, key); });
  data.resize(data.size() - 2);
  rejects([&] { decrypt_file(data, key); });
}

void legacy() {
  bytes input(17, 42);
  auto packed = encrypt_file(input, key, {});
  for (char version : {'1', '2', '3'}) {
    bytes old(packed.begin(), packed.begin() + (version == '1' ? 24 : 32));
    old[3] = version;
    if (version == '2')
      old.insert(old.end(), {0, 0, 0, 17});
    old.insert(old.end(), packed.begin() + 32, packed.begin() + 48);
    if (version == '3')
      old.insert(old.end(), {0, 0, 0, 17});
    old.insert(old.end(), packed.begin() + 56, packed.begin() + 64);
    old.push_back(0);
    if (version == '1')
      old.insert(old.end(), packed.begin() + 24, packed.begin() + 32);
    if (version == '3')
      old.insert(old.end(), {0, 0, 0, 1, 0, 0, 0, 32});
    old.insert(old.end(), packed.begin() + 64, packed.end());
    check(decrypt_file(old, key) == input);
  }
}

void large() {
  namespace fs = std::filesystem;
  const auto dir = fs::temp_directory_path() /
                   ("cw-test-" + std::to_string(randombytes_random()));
  check(fs::create_directory(dir));
  struct cleanup {
    fs::path path;
    ~cleanup() {
      std::error_code ec;
      fs::remove_all(path, ec);
    }
  } guard{dir};
  constexpr uint64_t size = 65ULL * 1024 * 1024 + 1;
  std::ofstream(dir / "source").close();
  fs::resize_file(dir / "source", size);
  {
    std::ifstream in(dir / "source", std::ios::binary);
    std::ofstream out(dir / "cipher", std::ios::binary);
    encrypt_file(in, out, size, key, {algorithm::twofish});
  }
  {
    std::ifstream in(dir / "cipher", std::ios::binary);
    std::ofstream out(dir / "decoded", std::ios::binary);
    decrypt_file(in, out, key);
  }
  check(fs::file_size(dir / "decoded") == size);
  std::ifstream in(dir / "decoded", std::ios::binary);
  char block[8192];
  while (in.read(block, sizeof block) || in.gcount())
    check(std::all_of(block, block + in.gcount(), [](char c) { return !c; }));
  check(in.eof());
}
} // namespace
int main(int argc, char **argv) {
  try {
    check(argc == 2 && sodium_init() >= 0);
    std::string test = argv[1];
    if (test == "vectors")
      vectors();
    else if (test == "files")
      files();
    else if (test == "delta")
      delta();
    else if (test == "invalid")
      invalid();
    else if (test == "legacy")
      legacy();
    else if (test == "large")
      large();
    else
      return 2;
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
