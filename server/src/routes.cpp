#include "server/routes.hpp"

#include <algorithm>
#include <iostream>
#include <mutex>

#include <nlohmann/json.hpp>
#include <sodium.h>

#include "server/database.hpp"

namespace server {

namespace {
namespace fs = std::filesystem;
std::mutex storage_mutex;

using json = nlohmann::json;
using status = http::status;

struct api_error {
  status code;
  std::string message;
};

response reply(const request &req, status code, std::string body,
               std::string type = "application/json") {
  response res{code, req.version()};
  res.set(http::field::content_type, type);
  res.keep_alive(false);
  res.body() = std::move(body);
  res.prepare_payload();
  return res;
}

std::string to_hex(const unsigned char *data, std::size_t size) {
  std::string hex(size * 2 + 1, '\0');
  sodium_bin2hex(hex.data(), hex.size(), data, size);
  hex.pop_back();
  return hex;
}

std::string random_hex() {
  unsigned char data[32];
  randombytes_buf(data, sizeof data);
  return to_hex(data, sizeof data);
}

std::string digest(const std::string &value) {
  unsigned char hash[crypto_generichash_BYTES];
  crypto_generichash(hash, sizeof hash,
                     reinterpret_cast<const unsigned char *>(value.data()),
                     value.size(), nullptr, 0);
  return to_hex(hash, sizeof hash);
}

std::pair<std::string, std::string> credentials(const request &req) {
  const auto body = json::parse(req.body());
  auto login = body.at("login").get<std::string>();
  auto password = body.at("password").get<std::string>();
  const bool valid_login =
      login.size() >= 3 && login.size() <= 32 &&
      std::all_of(login.begin(), login.end(),
                  [](unsigned char c) { return std::isalnum(c) || c == '_'; });
  if (!valid_login)
    throw api_error{status::bad_request,
                    "login: 3-32 latin letters, digits or _"};
  if (password.size() < 6 || password.size() > 128)
    throw api_error{status::bad_request, "password: 6-128 characters"};
  return {login, password};
}

response register_user(database &db, const request &req) {
  const auto [login, password] = credentials(req);
  char hash[crypto_pwhash_STRBYTES];
  if (crypto_pwhash_str(hash, password.c_str(), password.size(),
                        crypto_pwhash_OPSLIMIT_INTERACTIVE,
                        crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    throw std::runtime_error("password hashing failed");

  const auto rows =
      db.query("INSERT INTO users (login, password_hash) VALUES ($1, $2) "
               "ON CONFLICT (login) DO NOTHING RETURNING id",
               {login, hash});
  if (rows.empty())
    throw api_error{status::conflict, "login is already taken"};
  return reply(req, status::created, "{}");
}

response log_in(database &db, const request &req) {
  const auto [login, password] = credentials(req);
  const auto rows =
      db.query("SELECT id, password_hash FROM users WHERE login = $1", {login});
  if (rows.empty() ||
      crypto_pwhash_str_verify(rows[0][1].c_str(), password.c_str(),
                               password.size()) != 0)
    throw api_error{status::unauthorized, "wrong login or password"};

  const auto token = random_hex();
  db.query("INSERT INTO tokens VALUES ($1, $2, now() + interval '1 hour')",
           {digest(token), rows[0][0]});
  return reply(req, status::ok, json{{"token", token}}.dump());
}

std::pair<std::string, std::string> authorize(database &db,
                                              const request &req) {
  const std::string header(req[http::field::authorization]);
  if (header.starts_with("Bearer ")) {
    const auto rows = db.query(
        "SELECT u.id, u.login FROM tokens t JOIN users u ON u.id = t.user_id "
        "WHERE t.token_hash = $1 AND t.expires_at > now()",
        {digest(header.substr(7))});
    if (!rows.empty())
      return {rows[0][0], rows[0][1]};
  }
  throw api_error{status::unauthorized, "authorization required"};
}

response list_files(const config &cfg, database &db, const request &req,
                    const std::string &user, const std::string &login) {
  auto files = json::array();
  for (const auto &file : db.query("SELECT id, name, size FROM files "
                                   "WHERE user_id = $1 ORDER BY name",
                                   {user})) {
    if (!std::filesystem::is_regular_file(cfg.storage / file[0])) {
      continue;
    }
    files.push_back({{"id", file[0]},
                     {"path", "/" + login + "/" + file[1]},
                     {"size", std::stoull(file[2])}});
  }
  return reply(req, status::ok, files.dump());
}

// Resolve an interrupted commit using the durable database state.
void reconcile(const config &cfg, const fs::path &stage) {
  const auto id = stage.stem().string();
  const auto path = cfg.storage / id;
  database probe(cfg.database_url);
  // Wait for any in-flight INSERT or DELETE after a lost COMMIT response.
  probe.query("BEGIN");
  probe.query("LOCK TABLE files IN SHARE MODE");
  const bool exists =
      !probe.query("SELECT 1 FROM files WHERE id=$1", {id}).empty();
  probe.query("COMMIT");
  if (stage.extension() == ".deleted" && exists)
    fs::rename(stage, path);
  else {
    if (stage.extension() == ".upload" && !exists && fs::exists(path) &&
        fs::equivalent(path, stage))
      fs::remove(path);
    fs::remove(stage);
  }
}

response add_file(const config &cfg, database &db, const request &req,
                  const std::string &user, const fs::path &upload) {
  const std::string name(req["X-File-Name"]);
  const bool bad = name.empty() || name == "." || name == ".." ||
                   name.size() > 255 ||
                   name.find_first_of("/\\") != std::string::npos ||
                   std::any_of(name.begin(), name.end(),
                               [](unsigned char c) { return c < 32; });
  if (bad)
    throw api_error{status::bad_request, "invalid file name"};

  if (upload.empty())
    return reply(req, status::ok, "{}"); // Header preflight
  const auto id = upload.stem().string();
  const auto path = cfg.storage / id;
  const auto size = fs::file_size(upload);
  db.query("BEGIN");
  if (db.query("INSERT INTO files VALUES ($1,$2,$3,$4) ON CONFLICT "
               "(user_id,name) DO NOTHING RETURNING id",
               {id, user, name, std::to_string(size)})
          .empty())
    throw api_error{status::conflict, "file already exists"};
  // Keep the staging link until COMMIT is confirmed.
  fs::create_hard_link(upload, path);
  try {
    db.query("COMMIT");
  } catch (...) {
    reconcile(cfg, upload);
    throw;
  }
  std::error_code ec;
  fs::remove(upload, ec);
  if (ec)
    std::cerr << "Deferred cleanup " << upload << ": " << ec.message() << '\n';
  return reply(req, status::created, json{{"id", id}}.dump());
}

response get_file(const config &cfg, database &db, const request &req,
                  const std::string &user, const std::string &id,
                  file_response &download) {
  if (db.query("SELECT 1 FROM files WHERE id=$1 AND user_id=$2", {id, user})
          .empty())
    throw api_error{status::not_found, "file not found"};
  boost::system::error_code ec;
  download.body().open((cfg.storage / id).c_str(),
                       boost::beast::file_mode::scan, ec);
  if (ec)
    throw std::runtime_error(ec.message());
  download.version(req.version());
  download.set(http::field::content_type, "application/octet-stream");
  download.keep_alive(false);
  download.prepare_payload();
  return reply(req, status::ok, {});
}

response delete_file(const config &cfg, database &db, const request &req,
                     const std::string &user, const std::string &id) {
  db.query("BEGIN");
  if (db.query("DELETE FROM files WHERE id=$1 AND user_id=$2 RETURNING id",
               {id, user})
          .empty())
    throw api_error{status::not_found, "file not found"};
  auto path = cfg.storage / id;
  auto staged = cfg.storage / (id + ".deleted");
  if (!fs::is_regular_file(path))
    throw std::runtime_error("Missing storage file");
  fs::rename(path, staged);
  try {
    db.query("COMMIT");
  } catch (...) {
    reconcile(cfg, staged);
    throw;
  }
  std::error_code ec;
  fs::remove(staged, ec);
  if (ec)
    std::cerr << "Deferred cleanup " << staged << ": " << ec.message() << '\n';
  return reply(req, status::ok, "{}");
}

response route(const config &cfg, const request &req, file_response &download,
               const fs::path &upload) {
  database db(cfg.database_url);
  const std::string target(req.target());
  const auto method = req.method();

  if (method == http::verb::post && target == "/register")
    return register_user(db, req);
  if (method == http::verb::post && target == "/login")
    return log_in(db, req);

  const auto [user, login] = authorize(db, req);
  std::lock_guard lock(storage_mutex);
  if (target == "/files" && method == http::verb::get)
    return list_files(cfg, db, req, user, login);
  if (target == "/files" && method == http::verb::post)
    return add_file(cfg, db, req, user, upload);
  if (target.starts_with("/files/")) {
    const auto id = target.substr(7);
    if (method == http::verb::get)
      return get_file(cfg, db, req, user, id, download);
    if (method == http::verb::delete_)
      return delete_file(cfg, db, req, user, id);
  }
  throw api_error{status::not_found, "unknown route"};
}

response error(const request &req, status code, const std::string &message) {
  return reply(req, code, json{{"error", message}}.dump());
}

} // namespace

fs::path upload_path(const config &cfg) {
  return cfg.storage / (random_hex() + ".upload");
}

void recover_storage(const config &cfg) {
  for (const auto &entry : fs::directory_iterator(cfg.storage)) {
    const auto &p = entry.path();
    auto id = p.stem().string();
    if ((p.extension() == ".upload" || p.extension() == ".deleted") &&
        id.size() == 64 &&
        id.find_first_not_of("0123456789abcdef") == std::string::npos &&
        entry.is_regular_file())
      reconcile(cfg, p);
  }
}

response handle(const config &cfg, const request &req, file_response &download,
                const fs::path &upload) {
  try {
    return route(cfg, req, download, upload);
  } catch (const api_error &e) {
    return error(req, e.code, e.message);
  } catch (const json::exception &) {
    return error(req, status::bad_request, "malformed request");
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return error(req, status::internal_server_error, "internal server error");
  }
}

} // namespace server
