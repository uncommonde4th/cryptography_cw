#include "database.hpp"
#include "routes.hpp"
#include <fstream>
#include <iostream>
#include <sodium.h>

namespace fs = std::filesystem;
namespace {
bool committed = false;
bool pending = false;
bool fail_commit = false;
void check(bool value) {
  if (!value)
    throw std::runtime_error("Storage check failed");
}
} // namespace

// Substitute only the database boundary. File operations and routes are real.
namespace server {
database::database(const std::string &) : connection_(nullptr, &PQfinish) {}
std::vector<row> database::query(const std::string &sql,
                                 const std::vector<std::string> &) {
  if (sql.starts_with("SELECT u.id"))
    return {{"1", "test"}};
  if (sql == "BEGIN")
    pending = committed;
  else if (sql.starts_with("LOCK TABLE"))
    return {};
  else if (sql.starts_with("INSERT INTO files")) {
    pending = true;
    return {{"id"}};
  } else if (sql.starts_with("DELETE FROM files")) {
    pending = false;
    return {{"id"}};
  } else if (sql.starts_with("SELECT 1 FROM files")) {
    if (committed)
      return {{"1"}};
    return {};
  } else if (sql == "COMMIT") {
    if (fail_commit) {
      fail_commit = false;
      throw std::runtime_error("Simulated commit failure");
    }
    committed = pending;
  } else
    throw std::logic_error(sql);
  return {};
}
} // namespace server

int main() {
  using namespace server;
  try {
    check(sodium_init() >= 0);
    config cfg{"", fs::temp_directory_path() /
                       ("cw-storage-" + std::to_string(randombytes_random()))};
    check(fs::create_directory(cfg.storage));
    struct cleanup {
      fs::path path;
      ~cleanup() {
        std::error_code ec;
        fs::remove_all(path, ec);
      }
    } guard{cfg.storage};
    auto upload = upload_path(cfg);
    auto id = upload.stem().string();
    auto path = cfg.storage / id;
    auto trash = cfg.storage / (id + ".deleted");
    request post{http::verb::post, "/files", 11};
    post.set("X-File-Name", "test.bin");
    post.set(http::field::authorization, "Bearer test");
    request remove{http::verb::delete_, "/files/" + id, 11};
    remove.set(http::field::authorization, "Bearer test");
    file_response file;
    std::ofstream(upload) << "data";
    fail_commit = true;
    check(handle(cfg, post, file, upload).result() ==
          http::status::internal_server_error);
    check(!committed && fs::is_empty(cfg.storage));
    std::ofstream(upload) << "data";
    check(handle(cfg, post, file, upload).result() == http::status::created);
    check(committed && fs::file_size(path) == 4 && !fs::exists(upload));
    fail_commit = true;
    check(handle(cfg, remove, file).result() ==
          http::status::internal_server_error);
    check(committed && fs::file_size(path) == 4 && !fs::exists(trash));
    fs::rename(path, trash);
    recover_storage(cfg);
    check(fs::file_size(path) == 4);
    check(handle(cfg, remove, file).result() == http::status::ok);
    check(!committed && fs::is_empty(cfg.storage));
    std::ofstream(upload) << "partial";
    fs::create_hard_link(upload, path);
    recover_storage(cfg);
    check(fs::is_empty(cfg.storage));
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
