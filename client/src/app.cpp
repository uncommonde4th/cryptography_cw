#include "app.hpp"

#include <chrono>

#include <imgui.h>

namespace client {

app::app() : api_("127.0.0.1", "8080") {}

void app::run(std::function<completion()> task) {
  status_ = "Working...";
  pending_ = std::async(std::launch::async, std::move(task));
}

void app::poll() {
  if (!pending_.valid() ||
      pending_.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
    return;
  try {
    status_.clear();
    pending_.get()();
  } catch (const std::exception &e) {
    status_ = e.what();
  }
}

void app::refresh() {
  run([this]() -> completion {
    auto files = api_.list_files();
    return [this, files] { files_ = files; };
  });
}

void app::draw() {
  poll();

  const auto *viewport = ImGui::GetMainViewport();
  ImGui::SetNextWindowPos(viewport->WorkPos);
  ImGui::SetNextWindowSize(viewport->WorkSize);
  ImGui::Begin("main", nullptr, ImGuiWindowFlags_NoDecoration);

  ImGui::BeginDisabled(pending_.valid());
  if (authorized_)
    draw_files();
  else
    draw_auth();
  ImGui::EndDisabled();

  ImGui::Separator();
  ImGui::TextWrapped("%s", status_.c_str());
  ImGui::End();
}

void app::draw_auth() {
  ImGui::InputText("Login", login_, sizeof login_);
  ImGui::InputText("Password", password_, sizeof password_,
                   ImGuiInputTextFlags_Password);

  if (ImGui::Button("Sign in")) {
    run([this, login = std::string(login_),
         password = std::string(password_)]() -> completion {
      api_.log_in(login, password);
      return [this] {
        authorized_ = true;
        password_[0] = '\0';
        refresh();
      };
    });
  }
  ImGui::SameLine();
  if (ImGui::Button("Register")) {
    run([this, login = std::string(login_),
         password = std::string(password_)]() -> completion {
      api_.register_user(login, password);
      return [this] { status_ = "Registered, you can sign in now"; };
    });
  }
}

void app::draw_files() {
  if (ImGui::Button("Refresh"))
    refresh();
  ImGui::SameLine();
  if (ImGui::Button("Sign out")) {
    api_.log_out();
    files_.clear();
    status_.clear();
    authorized_ = false;
    return;
  }

  if (!ImGui::BeginTable("files", 3,
                         ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg))
    return;
  ImGui::TableSetupColumn("Path");
  ImGui::TableSetupColumn("Size, bytes");
  ImGui::TableSetupColumn("Actions");
  ImGui::TableHeadersRow();
  for (const auto &file : files_) {
    ImGui::PushID(file.id.c_str());
    ImGui::TableNextColumn();
    ImGui::TextUnformatted(file.path.c_str());
    ImGui::TableNextColumn();
    ImGui::Text("%llu", static_cast<unsigned long long>(file.size));
    ImGui::TableNextColumn();
    if (ImGui::SmallButton("Delete") && !pending_.valid()) {
      run([this, id = file.id]() -> completion {
        api_.remove(id);
        return [this] { refresh(); };
      });
    }
    ImGui::PopID();
  }
  ImGui::EndTable();
}

} // namespace client
