#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include <boost/beast/http.hpp>

#include "crypto/symmetric_cipher.hpp"

namespace client {

struct file_info {
  std::string id;
  std::string path;
  std::uint64_t size;
};

class api_client {
public:
  api_client(std::string host, std::string port);

  void register_user(const std::string &login, const std::string &password);
  void log_in(const std::string &login, const std::string &password);
  void log_out();
  bool session_expired() const;
  bool consume_session_expired();

  std::vector<file_info> list_files();
  std::string upload(const std::string &name,
                     const std::filesystem::path &data);
  void download(const std::string &id, const std::filesystem::path &path);
  void remove(const std::string &id);

private:
  std::string send(boost::beast::http::verb method, const std::string &target,
                   std::string body = {}, const std::string &file_name = {},
                   const std::filesystem::path &path = {});

  std::string host_;
  std::string port_;
  std::string token_;
  std::chrono::steady_clock::time_point token_expires_at_{};
  bool session_expired_ = false;
};

} // namespace client
