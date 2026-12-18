#include "client/api_client.hpp"

#include <exception>
#include <stdexcept>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <nlohmann/json.hpp>

namespace client {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = asio::ip::tcp;
using json = nlohmann::json;

namespace {

asio::awaitable<http::response<http::string_body>>
exchange(std::string host, std::string port,
         http::request<http::string_body> request, std::filesystem::path path) {
  const auto executor = co_await asio::this_coro::executor;
  tcp::resolver resolver(executor);
  beast::tcp_stream stream(executor);

  const auto endpoints =
      co_await resolver.async_resolve(host, port, asio::use_awaitable);
  stream.expires_after(std::chrono::seconds(30));
  co_await stream.async_connect(endpoints, asio::use_awaitable);
  stream.expires_after(std::chrono::seconds(60));
  if (!path.empty() && request.method() == http::verb::post) {
    http::request<http::file_body> upload;
    upload.base() = request.base();
    beast::error_code ec;
    upload.body().open(path.c_str(), beast::file_mode::scan, ec);
    if (ec)
      throw std::runtime_error(ec.message());
    upload.prepare_payload();
    http::request_serializer<http::file_body> writer(upload);
    while (!writer.is_done()) {
      stream.expires_after(std::chrono::seconds(60));
      co_await http::async_write_some(stream, writer, asio::use_awaitable);
    }
  } else {
    co_await http::async_write(stream, request, asio::use_awaitable);
  }

  stream.expires_after(std::chrono::seconds(60));
  beast::flat_buffer buffer;
  http::response_parser<http::string_body> parser;
  const bool download = !path.empty() && request.method() == http::verb::get;
  parser.body_limit(download ? UINT64_MAX : 64ULL * 1024 * 1024);
  co_await http::async_read_header(stream, buffer, parser, asio::use_awaitable);
  if (download && parser.get().result() == http::status::ok) {
    http::response_parser<http::file_body> file(std::move(parser));
    beast::error_code ec;
    file.get().body().open(path.c_str(), beast::file_mode::write_new, ec);
    if (ec)
      throw std::runtime_error(ec.message());
    while (!file.is_done()) {
      stream.expires_after(std::chrono::seconds(60));
      co_await http::async_read_some(stream, buffer, file, asio::use_awaitable);
    }
    file.get().body().file().close(ec);
    if (ec)
      throw std::runtime_error(ec.message());
    co_return http::response<http::string_body>{http::status::ok, 11};
  }
  if (download && parser.content_length().value_or(UINT64_MAX) > 65536)
    throw std::runtime_error("Invalid error response");
  co_await http::async_read(stream, buffer, parser, asio::use_awaitable);
  co_return parser.release();
}

} // namespace

api_client::api_client(std::string host, std::string port)
    : host_(std::move(host)), port_(std::move(port)) {}

std::string api_client::send(http::verb method, const std::string &target,
                             std::string body, const std::string &file_name,
                             const std::filesystem::path &path) {
  http::request<http::string_body> request{method, target, 11};
  request.set(http::field::host, host_);
  if (!token_.empty())
    request.set(http::field::authorization, "Bearer " + token_);
  if (!file_name.empty())
    request.set("X-File-Name", file_name);
  request.body() = std::move(body);
  request.prepare_payload();

  asio::io_context context;
  http::response<http::string_body> response;
  std::exception_ptr failure;
  asio::co_spawn(context, exchange(host_, port_, std::move(request), path),
                 [&](std::exception_ptr e, auto result) {
                   failure = e;
                   if (!e)
                     response = std::move(result);
                 });
  context.run();
  if (failure) {
    try {
      std::rethrow_exception(failure);
    } catch (const boost::system::system_error &e) {
      throw std::runtime_error("Нет связи с сервером: " + e.code().message());
    }
  }

  if (http::to_status_class(response.result()) !=
      http::status_class::successful) {
    if (response.result() == http::status::unauthorized && !token_.empty())
      session_expired_ = true;
    const auto error = json::parse(response.body(), nullptr, false);
    throw std::runtime_error(error.is_object()
                                 ? error.value("error", "request failed")
                                 : "request failed");
  }
  return std::move(response.body());
}

void api_client::register_user(const std::string &login,
                               const std::string &password) {
  send(http::verb::post, "/register",
       json{{"login", login}, {"password", password}}.dump());
}

void api_client::log_in(const std::string &login, const std::string &password) {
  const auto body = send(http::verb::post, "/login",
                         json{{"login", login}, {"password", password}}.dump());
  token_ = json::parse(body).at("token").get<std::string>();
  token_expires_at_ = std::chrono::steady_clock::now() + std::chrono::hours(1);
  session_expired_ = false;
}

void api_client::log_out() {
  token_.clear();
  token_expires_at_ = {};
  session_expired_ = false;
}

bool api_client::session_expired() const {
  return !token_.empty() &&
         token_expires_at_ != std::chrono::steady_clock::time_point{} &&
         std::chrono::steady_clock::now() >= token_expires_at_;
}

bool api_client::consume_session_expired() {
  const bool expired = session_expired_;
  session_expired_ = false;
  return expired;
}

std::vector<file_info> api_client::list_files() {
  std::vector<file_info> files;
  for (const auto &item : json::parse(send(http::verb::get, "/files")))
    files.push_back({item.at("id"), item.at("path"), item.at("size")});
  return files;
}

std::string api_client::upload(const std::string &name,
                               const std::filesystem::path &data) {
  const auto body = send(http::verb::post, "/files", {}, name, data);
  return json::parse(body).at("id").get<std::string>();
}

void api_client::download(const std::string &id,
                          const std::filesystem::path &path) {
  send(http::verb::get, "/files/" + id, {}, {}, path);
}

void api_client::remove(const std::string &id) {
  send(http::verb::delete_, "/files/" + id);
}

} // namespace client
