#include <algorithm>
#include <cstdlib>
#include <iostream>

#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <sodium.h>

#include "database.hpp"
#include "routes.hpp"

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
    http::request_parser<http::string_body> parser;
    parser.body_limit(64 * 1024 * 1024);
    co_await http::async_read(stream, buffer, parser, asio::use_awaitable);

    auto response = server::handle(cfg, parser.get());

    stream.expires_after(std::chrono::seconds(60));
    co_await http::async_write(stream, response, asio::use_awaitable);
  } catch (const std::exception &e) {
    std::cerr << "session: " << e.what() << '\n';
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
    asio::co_spawn(
        context,
        listen(
            tcp::acceptor(context, {asio::ip::make_address("127.0.0.1"), port}),
            cfg),
        asio::detached);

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
