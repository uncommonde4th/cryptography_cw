#pragma once

#include <cstdint>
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

  std::vector<file_info> list_files();
  void upload(const std::string &name, const crypto::bytes &data);
  crypto::bytes download(const std::string &id);
  void remove(const std::string &id);

private:
  std::string send(boost::beast::http::verb method, const std::string &target,
                   std::string body = {}, const std::string &file_name = {});

  std::string host_;
  std::string port_;
  std::string token_;
};

} // namespace client
