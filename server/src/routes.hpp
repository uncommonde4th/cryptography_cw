#pragma once

#include <filesystem>
#include <string>

#include <boost/beast/http.hpp>

namespace server {

namespace http = boost::beast::http;

using request = http::request<http::string_body>;
using response = http::response<http::string_body>;

struct config {
  std::string database_url;
  std::filesystem::path storage;
};

using file_response = http::response<http::file_body>;
void recover_storage(const config &cfg);
std::filesystem::path upload_path(const config &cfg);
response handle(const config &cfg, const request &req, file_response &download,
                const std::filesystem::path &upload = {});

} // namespace server
