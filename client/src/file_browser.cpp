#include "client/file_browser.hpp"

#include <algorithm>

#include <imgui.h>

namespace client {

void file_browser::open(kind what, std::filesystem::path start) {
  kind_ = what;
  std::error_code error;
  if (!std::filesystem::is_directory(start, error)) {
    start = start.parent_path();
  }
  if (!std::filesystem::is_directory(start, error)) {
    start = std::filesystem::current_path();
  }
  go_to(std::filesystem::absolute(start));
  open_requested_ = true;
}

void file_browser::go_to(std::filesystem::path directory) {
  std::error_code error;
  std::vector<entry> found;
  for (std::filesystem::directory_iterator it(
           directory,
           std::filesystem::directory_options::skip_permission_denied, error);
       !error && it != std::filesystem::directory_iterator();
       it.increment(error)) {
    const auto name = it->path().filename().string();
    std::error_code status_error;
    const bool is_directory = it->is_directory(status_error);
    if (name.starts_with('.') || status_error) {
      continue;
    }
    if (is_directory || kind_ == kind::file) {
      found.push_back({it->path(), is_directory});
    }
  }

  if (error) {
    error_ = "Не удалось открыть папку: " + error.message();
    return;
  }
  error_.clear();
  std::sort(found.begin(), found.end(), [](const entry &a, const entry &b) {
    if (a.directory != b.directory) {
      return a.directory;
    }
    return a.path.filename() < b.path.filename();
  });
  entries_ = std::move(found);
  current_ = std::move(directory);
}

std::optional<std::filesystem::path> file_browser::draw() {
  const char *title =
      kind_ == kind::file ? "Выбор файла###browser" : "Выбор папки###browser";
  if (open_requested_) {
    ImGui::OpenPopup(title);
    open_requested_ = false;
  }

  ImGui::SetNextWindowSize(ImVec2(640, 460), ImGuiCond_Appearing);
  if (!ImGui::BeginPopupModal(title, nullptr)) {
    return std::nullopt;
  }

  std::optional<std::filesystem::path> chosen;
  std::optional<std::filesystem::path> next;

  ImGui::TextWrapped("%s", current_.string().c_str());
  if (current_.has_parent_path() && current_.parent_path() != current_ &&
      ImGui::Button("Назад")) {
    next = current_.parent_path();
  }

  if (!error_.empty()) {
    ImGui::TextColored(ImVec4(1.0f, 0.4f, 0.4f, 1.0f), "%s", error_.c_str());
  }

  const float footer = ImGui::GetFrameHeightWithSpacing() + 4.0f;
  ImGui::BeginChild("entries", ImVec2(0, -footer), ImGuiChildFlags_Borders);
  for (std::size_t i = 0; i < entries_.size(); ++i) {
    const auto &item = entries_[i];
    const auto label =
        (item.directory ? "[папка] " : "") + item.path.filename().string();
    ImGui::PushID(static_cast<int>(i));
    if (ImGui::Selectable(label.c_str(), false)) {
      if (item.directory) {
        next = item.path;
      } else {
        chosen = item.path;
      }
    }
    ImGui::PopID();
  }
  ImGui::EndChild();

  if (kind_ == kind::directory && ImGui::Button("Выбрать эту папку")) {
    chosen = current_;
  }
  if (kind_ == kind::directory) {
    ImGui::SameLine();
  }
  if (ImGui::Button("Отмена")) {
    ImGui::CloseCurrentPopup();
  }

  if (chosen) {
    ImGui::CloseCurrentPopup();
  }
  ImGui::EndPopup();

  if (next) {
    go_to(*next);
  }
  return chosen;
}

} // namespace client
