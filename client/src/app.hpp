#pragma once

#include <functional>
#include <future>
#include <string>
#include <vector>

#include "api_client.hpp"

namespace client {

class app {
public:
  app();
  void draw();

private:
  using completion = std::function<void()>;

  void run(std::function<completion()> task);
  void poll();
  void refresh();
  void draw_auth();
  void draw_files();

  api_client api_;
  std::vector<file_info> files_;
  std::string status_;
  char login_[33]{};
  char password_[129]{};
  bool authorized_ = false;
  std::future<completion> pending_;
};

} // namespace client
