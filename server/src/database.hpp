#pragma once

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <libpq-fe.h>

namespace server {

using row = std::vector<std::string>;

class database {
public:
  explicit database(const std::string &url);

  std::vector<row> query(const std::string &sql,
                         const std::vector<std::string> &params = {});

private:
  std::unique_ptr<PGconn, decltype(&PQfinish)> connection_;
};

void create_schema(const std::string &url);

} // namespace server
