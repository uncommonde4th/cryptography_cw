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

response handle(const config &cfg, const request &req);

} // namespace server
