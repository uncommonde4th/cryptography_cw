#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <future>
#include <optional>
#include <string>
#include <vector>

#include "client/api_client.hpp"
#include "client/file_browser.hpp"

namespace client {

class app {
public:
  app();
  void draw();

private:
  using completion = std::function<void()>;
  enum class browse_target { none, upload_file, download_directory };

  void run(const std::string &message, std::function<completion()> task);
  void poll();
  void fail(const std::string &message);
  void refresh(const std::string &done = {});
  void sign_in();
  void sign_up();
  void sign_out();
  void start_upload();
  void start_download();
  void draw_auth();
  void draw_upload();
  void draw_files();
  void draw_dialogs();
  void draw_download_dialog();
  void draw_delete_dialog();

  api_client api_;
  file_browser browser_;
  browse_target browse_target_ = browse_target::none;
  std::vector<file_info> files_;
  std::optional<file_info> selected_;
  bool download_requested_ = false;
  bool delete_requested_ = false;

  std::string status_;
  bool status_is_error_ = false;
  std::string login_;
  std::string password_;
  std::string current_login_;
  std::string upload_path_;
  std::string upload_key_;
  bool show_upload_key_ = false;
  bool store_key_on_computer_ = false;
  std::uint64_t delta_ = 1;
  std::string download_directory_;
  std::string download_key_;
  bool show_download_key_ = false;
  int algorithm_ = 0;
  int key_size_ = 2;
  int mode_ = 1;
  int padding_ = 2;
  bool authorized_ = false;
  std::future<completion> pending_;
};

} // namespace client
