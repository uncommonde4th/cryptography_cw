#pragma once

#include <filesystem>
#include <optional>
#include <vector>

namespace client {

class file_browser {
public:
  enum class kind { file, directory };

  void open(kind what, std::filesystem::path start);
  std::optional<std::filesystem::path> draw();

private:
  struct entry {
    std::filesystem::path path;
    bool directory;
  };

  void go_to(std::filesystem::path directory);

  kind kind_ = kind::file;
  bool open_requested_ = false;
  std::filesystem::path current_;
  std::vector<entry> entries_;
  std::string error_;
};

} // namespace client
