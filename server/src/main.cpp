#include <algorithm>
#include <cstdlib>
#include <iostream>

#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <sodium.h>

#include "server/database.hpp"
#include "server/routes.hpp"

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = asio::ip::tcp;

namespace {

std::string env(const char *name, const char *fallback) {
  const char *value = std::getenv(name);
  return value ? value : fallback;
}

asio::awaitable<void> session(tcp::socket socket, const server::config &cfg) {
  try {
    beast::tcp_stream stream(std::move(socket));
    stream.expires_after(std::chrono::seconds(60));

    beast::flat_buffer buffer;
    http::request_parser<http::empty_body> header;
    header.body_limit(UINT64_MAX);
    co_await http::async_read_header(stream, buffer, header,
                                     asio::use_awaitable);
    server::request req;
    req.base() = header.get().base();
    server::file_response download;
    server::response response;
    if (req.method() == http::verb::post && req.target() == "/files") {
      response = server::handle(cfg, req, download);
      if (response.result() == http::status::ok) {
        struct temporary {
          std::filesystem::path path;
          ~temporary() {
            std::error_code ec;
            if (std::filesystem::hard_link_count(path, ec) == 1)
              std::filesystem::remove(path, ec);
          }
        };
        auto path = server::upload_path(cfg);
        http::request_parser<http::file_body> file(std::move(header));
        beast::error_code ec;
        file.get().body().open(path.c_str(), beast::file_mode::write_new, ec);
        if (ec)
          throw std::runtime_error(ec.message());
        temporary cleanup{path};
        while (!file.is_done()) {
          stream.expires_after(std::chrono::seconds(60));
          co_await http::async_read_some(stream, buffer, file,
                                         asio::use_awaitable);
        }
        file.get().body().file().close(ec);
        if (ec)
          throw std::runtime_error(ec.message());
        response = server::handle(cfg, req, download, path);
      }
    } else {
      if (header.content_length().value_or(0) > 1024 * 1024 ||
          header.chunked()) {
        response = {http::status::payload_too_large, req.version()};
        response.prepare_payload();
      } else {
        http::request_parser<http::string_body> parser(std::move(header));
        co_await http::async_read(stream, buffer, parser, asio::use_awaitable);
        response = server::handle(cfg, parser.get(), download);
      }
    }
    if (download.body().is_open() && response.result() == http::status::ok) {
      http::response_serializer<http::file_body> writer(download);
      while (!writer.is_done()) {
        stream.expires_after(std::chrono::seconds(60));
        co_await http::async_write_some(stream, writer, asio::use_awaitable);
      }
    } else {
      stream.expires_after(std::chrono::seconds(60));
      co_await http::async_write(stream, response, asio::use_awaitable);
    }
  } catch (const std::exception &e) {
    std::cerr << "session: " << e.what() << '\n';
  }
}

asio::awaitable<void> clean_tokens(const server::config &cfg) {
  asio::steady_timer timer(co_await asio::this_coro::executor);
  for (;;) {
    try {
      server::database(cfg.database_url)
          .query("DELETE FROM tokens WHERE expires_at <= now()");
    } catch (const std::exception &e) {
      std::cerr << "Token cleanup: " << e.what() << '\n';
    }
    timer.expires_after(std::chrono::minutes(5));
    co_await timer.async_wait(asio::use_awaitable);
  }
}

asio::awaitable<void> listen(tcp::acceptor acceptor,
                             const server::config &cfg) {
  for (;;) {
    auto socket = co_await acceptor.async_accept(asio::use_awaitable);
    asio::co_spawn(acceptor.get_executor(), session(std::move(socket), cfg),
                   asio::detached);
  }
}

} // namespace

int main() {
  try {
    if (sodium_init() < 0)
      throw std::runtime_error("libsodium initialization failed");

    const server::config cfg{env("CW_DATABASE", "dbname=cryptocw"),
                             env("CW_STORAGE", "storage")};
    const auto port =
        static_cast<unsigned short>(std::stoi(env("CW_PORT", "8080")));

    std::filesystem::create_directories(cfg.storage);
    server::create_schema(cfg.database_url);

    asio::io_context context;
    tcp::acceptor listener(context,
                           {asio::ip::make_address("127.0.0.1"), port});
    server::recover_storage(cfg);
    asio::co_spawn(context, clean_tokens(cfg), asio::detached);
    asio::co_spawn(context, listen(std::move(listener), cfg), asio::detached);

    asio::signal_set signals(context, SIGINT, SIGTERM);
    signals.async_wait([&](auto, auto) { context.stop(); });

    std::cout << "listening on 127.0.0.1:" << port << std::endl;

    std::vector<std::jthread> workers;
    const auto count = std::max(2u, std::thread::hardware_concurrency());
    for (unsigned i = 0; i < count; ++i)
      workers.emplace_back([&] { context.run(); });
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
