#include "server/database.hpp"

#include <stdexcept>

namespace server {

database::database(const std::string &url)
    : connection_(PQconnectdb(url.c_str()), &PQfinish) {
  if (PQstatus(connection_.get()) != CONNECTION_OK)
    throw std::runtime_error(PQerrorMessage(connection_.get()));
}

std::vector<row> database::query(const std::string &sql,
                                 const std::vector<std::string> &params) {
  std::vector<const char *> values;
  for (const auto &param : params)
    values.push_back(param.c_str());

  std::unique_ptr<PGresult, decltype(&PQclear)> result(
      PQexecParams(connection_.get(), sql.c_str(),
                   static_cast<int>(values.size()), nullptr, values.data(),
                   nullptr, nullptr, 0),
      &PQclear);

  const auto status = PQresultStatus(result.get());
  if (status != PGRES_TUPLES_OK && status != PGRES_COMMAND_OK)
    throw std::runtime_error(PQerrorMessage(connection_.get()));

  std::vector<row> rows(PQntuples(result.get()));
  for (int i = 0; i < static_cast<int>(rows.size()); ++i)
    for (int j = 0; j < PQnfields(result.get()); ++j)
      rows[i].emplace_back(PQgetvalue(result.get(), i, j));
  return rows;
}

void create_schema(const std::string &url) {
  database db(url);
  db.query("CREATE TABLE IF NOT EXISTS users ("
           "id BIGSERIAL PRIMARY KEY,"
           "login TEXT NOT NULL UNIQUE,"
           "password_hash TEXT NOT NULL)");
  db.query("CREATE TABLE IF NOT EXISTS tokens ("
           "token_hash TEXT PRIMARY KEY,"
           "user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,"
           "expires_at TIMESTAMPTZ NOT NULL)");
  db.query("CREATE TABLE IF NOT EXISTS files ("
           "id TEXT PRIMARY KEY,"
           "user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,"
           "name TEXT NOT NULL,"
           "size BIGINT NOT NULL,"
           "UNIQUE (user_id, name))");
}

} // namespace server
