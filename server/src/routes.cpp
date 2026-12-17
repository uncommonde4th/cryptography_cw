#include "routes.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>

#include <nlohmann/json.hpp>
#include <sodium.h>

#include "database.hpp"

namespace server {

namespace {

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
      db.query("DELETE FROM files WHERE id = $1 AND user_id = $2",
               {file[0], user});
      continue;
    }
    files.push_back({{"id", file[0]},
                     {"path", "/" + login + "/" + file[1]},
                     {"size", std::stoull(file[2])}});
  }
  return reply(req, status::ok, files.dump());
}

response add_file(const config &cfg, database &db, const request &req,
                  const std::string &user) {
  const std::string name(req["X-File-Name"]);
  const bool bad = name.empty() || name.size() > 255 ||
                   name.find_first_of("/\\") != std::string::npos ||
                   std::any_of(name.begin(), name.end(),
                               [](unsigned char c) { return c < 32; });
  if (bad)
    throw api_error{status::bad_request, "invalid file name"};

  const auto id = random_hex();
  const auto path = cfg.storage / id;
  std::ofstream out(path, std::ios::binary);
  out.write(req.body().data(), static_cast<std::streamsize>(req.body().size()));
  out.close();
  if (!out)
    throw std::runtime_error("cannot write " + path.string());

  const auto rows =
      db.query("INSERT INTO files VALUES ($1, $2, $3, $4) "
               "ON CONFLICT (user_id, name) DO NOTHING RETURNING id",
               {id, user, name, std::to_string(req.body().size())});
  if (rows.empty()) {
    std::filesystem::remove(path);
    throw api_error{status::conflict, "file already exists"};
  }
  return reply(req, status::created, json{{"id", id}}.dump());
}

response get_file(const config &cfg, database &db, const request &req,
                  const std::string &user, const std::string &id) {
  if (db.query("SELECT 1 FROM files WHERE id = $1 AND user_id = $2", {id, user})
          .empty())
    throw api_error{status::not_found, "file not found"};
  std::ifstream in(cfg.storage / id, std::ios::binary);
  if (!in) {
    db.query("DELETE FROM files WHERE id = $1 AND user_id = $2", {id, user});
    throw api_error{status::not_found, "Файл удален на сервере"};
  }
  std::string data{std::istreambuf_iterator<char>(in), {}};
  return reply(req, status::ok, std::move(data), "application/octet-stream");
}

response delete_file(const config &cfg, database &db, const request &req,
                     const std::string &user, const std::string &id) {
  if (db.query("DELETE FROM files WHERE id = $1 AND user_id = $2 RETURNING id",
               {id, user})
          .empty())
    throw api_error{status::not_found, "file not found"};
  std::filesystem::remove(cfg.storage / id);
  return reply(req, status::ok, "{}");
}

response route(const config &cfg, const request &req) {
  database db(cfg.database_url);
  const std::string target(req.target());
  const auto method = req.method();

  if (method == http::verb::post && target == "/register")
    return register_user(db, req);
  if (method == http::verb::post && target == "/login")
    return log_in(db, req);

  const auto [user, login] = authorize(db, req);
  if (target == "/files" && method == http::verb::get)
    return list_files(cfg, db, req, user, login);
  if (target == "/files" && method == http::verb::post)
    return add_file(cfg, db, req, user);
  if (target.starts_with("/files/")) {
    const auto id = target.substr(7);
    if (method == http::verb::get)
      return get_file(cfg, db, req, user, id);
    if (method == http::verb::delete_)
      return delete_file(cfg, db, req, user, id);
  }
  throw api_error{status::not_found, "unknown route"};
}

response error(const request &req, status code, const std::string &message) {
  return reply(req, code, json{{"error", message}}.dump());
}

} // namespace

response handle(const config &cfg, const request &req) {
  try {
    return route(cfg, req);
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
