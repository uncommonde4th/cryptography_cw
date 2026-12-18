#include "client/app.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <optional>
#include <system_error>
#include <unordered_set>

#include <nlohmann/json.hpp>

#include <sodium.h>

#include <imgui.h>
#include <misc/cpp/imgui_stdlib.h>

#include "client/file_crypto.hpp"

namespace client {

namespace {

constexpr std::uint64_t max_random_delta =
    std::numeric_limits<std::uint64_t>::max();

const char *const algorithms[] = {"Serpent", "Twofish"};
const char *const key_sizes[] = {"128 бит", "192 бита", "256 бит"};
const char *const modes[] = {"ECB", "CBC", "PCBC",        "CFB",
                             "OFB", "CTR", "Random Delta"};
const char *const paddings[] = {"Zeros", "ANSI X.923", "PKCS7", "ISO 10126"};

template <std::size_t size>
void combo(const char *label, int &value, const char *const (&items)[size]) {
  ImGui::Combo(label, &value, items, static_cast<int>(size));
}

std::string generate_key(std::size_t key_size) {
  if (key_size != 16 && key_size != 24 && key_size != 32) {
    throw std::runtime_error("Недопустимый размер ключа");
  }
  if (sodium_init() < 0) {
    throw std::runtime_error(
        "Не удалось инициализировать генератор случайных чисел");
  }
  std::vector<unsigned char> random(key_size);
  randombytes_buf(random.data(), random.size());
  std::vector<char> hex(key_size * 2 + 1);
  sodium_bin2hex(hex.data(), hex.size(), random.data(), random.size());
  sodium_memzero(random.data(), random.size());
  return std::string(hex.data());
}

using json = nlohmann::json;

std::string home_directory();

std::filesystem::path key_store_directory() {
  return std::filesystem::path(home_directory()) / ".config" /
         "cryptography_cw";
}

std::filesystem::path key_store_path() {
  return key_store_directory() / "keys.json";
}

std::filesystem::path key_store_secret_path() {
  return key_store_directory() / ".key_store_secret";
}

void restrict_directory_permissions(const std::filesystem::path &path) {
  std::error_code error;
  std::filesystem::permissions(path, std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::replace, error);
  if (error) {
    throw std::runtime_error(
        "Не удалось ограничить доступ к каталогу локальных ключей");
  }
}

void restrict_file_permissions(const std::filesystem::path &path) {
  std::error_code error;
  std::filesystem::permissions(path,
                               std::filesystem::perms::owner_read |
                                   std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace, error);
  if (error) {
    throw std::runtime_error(
        "Не удалось ограничить доступ к локальному хранилищу ключей");
  }
}

std::array<unsigned char, crypto_secretbox_KEYBYTES> load_store_secret() {
  if (sodium_init() < 0) {
    throw std::runtime_error("Не удалось инициализировать libsodium");
  }
  std::filesystem::create_directories(key_store_directory());
  restrict_directory_permissions(key_store_directory());
  const auto path = key_store_secret_path();
  std::array<unsigned char, crypto_secretbox_KEYBYTES> secret{};
  if (std::filesystem::exists(path)) {
    std::ifstream in(path, std::ios::binary);
    in.read(reinterpret_cast<char *>(secret.data()), secret.size());
    if (!in || in.peek() != std::ifstream::traits_type::eof()) {
      sodium_memzero(secret.data(), secret.size());
      throw std::runtime_error("Файл локального секрета повреждён");
    }
    restrict_file_permissions(path);
    return secret;
  }
  randombytes_buf(secret.data(), secret.size());
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(secret.data()), secret.size());
    if (!out) {
      sodium_memzero(secret.data(), secret.size());
      throw std::runtime_error(
          "Не удалось создать локальный секрет хранилища ключей");
    }
  }
  restrict_file_permissions(path);
  return secret;
}

std::string to_hex(const unsigned char *data, std::size_t size) {
  std::vector<char> out(size * 2 + 1);
  sodium_bin2hex(out.data(), out.size(), data, size);
  return std::string(out.data());
}

std::vector<unsigned char> from_hex(const std::string &value) {
  std::vector<unsigned char> out(value.size() / 2);
  std::size_t written = 0;
  if (value.size() % 2 != 0 ||
      sodium_hex2bin(out.data(), out.size(), value.data(), value.size(),
                     nullptr, &written, nullptr) != 0) {
    throw std::runtime_error("Локальное хранилище ключей повреждено");
  }
  out.resize(written);
  return out;
}

json read_key_store() {
  const auto path = key_store_path();
  if (!std::filesystem::exists(path))
    return json::object();
  std::ifstream in(path);
  if (!in)
    throw std::runtime_error("Не удалось открыть локальное хранилище ключей");
  auto data = json::parse(in, nullptr, false);
  if (!data.is_object())
    throw std::runtime_error("Локальное хранилище ключей повреждено");
  restrict_file_permissions(path);
  return data;
}

void write_key_store(const json &data) {
  std::filesystem::create_directories(key_store_directory());
  restrict_directory_permissions(key_store_directory());
  const auto path = key_store_path();
  const auto temporary = path.string() + ".tmp";
  {
    std::ofstream out(temporary, std::ios::trunc);
    out << data.dump(2);
    if (!out)
      throw std::runtime_error(
          "Не удалось сохранить локальное хранилище ключей");
  }
  restrict_file_permissions(temporary);
  std::filesystem::rename(temporary, path);
  restrict_file_permissions(path);
}

void store_key(const std::string &login, const std::string &file_id,
               const std::string &key) {
  auto secret = load_store_secret();
  std::array<unsigned char, crypto_secretbox_NONCEBYTES> nonce{};
  randombytes_buf(nonce.data(), nonce.size());
  std::vector<unsigned char> cipher(key.size() + crypto_secretbox_MACBYTES);
  crypto_secretbox_easy(cipher.data(),
                        reinterpret_cast<const unsigned char *>(key.data()),
                        key.size(), nonce.data(), secret.data());
  auto data = read_key_store();
  data[login][file_id] = {{"nonce", to_hex(nonce.data(), nonce.size())},
                          {"cipher", to_hex(cipher.data(), cipher.size())}};
  write_key_store(data);
  sodium_memzero(secret.data(), secret.size());
  sodium_memzero(cipher.data(), cipher.size());
}

std::optional<std::string> load_key(const std::string &login,
                                    const std::string &file_id) {
  auto data = read_key_store();
  if (!data.contains(login) || !data[login].is_object() ||
      !data[login].contains(file_id))
    return std::nullopt;
  const auto entry = data[login][file_id];
  const auto nonce = from_hex(entry.at("nonce").get<std::string>());
  const auto cipher = from_hex(entry.at("cipher").get<std::string>());
  if (nonce.size() != crypto_secretbox_NONCEBYTES ||
      cipher.size() < crypto_secretbox_MACBYTES) {
    throw std::runtime_error("Локальная запись ключа повреждена");
  }
  auto secret = load_store_secret();
  std::vector<unsigned char> plain(cipher.size() - crypto_secretbox_MACBYTES);
  const int result = crypto_secretbox_open_easy(
      plain.data(), cipher.data(), cipher.size(), nonce.data(), secret.data());
  sodium_memzero(secret.data(), secret.size());
  if (result != 0)
    throw std::runtime_error("Не удалось открыть сохранённый ключ");
  std::string key(reinterpret_cast<const char *>(plain.data()), plain.size());
  sodium_memzero(plain.data(), plain.size());
  return key;
}

void erase_stored_key(const std::string &login, const std::string &file_id) {
  auto data = read_key_store();
  if (data.contains(login) && data[login].is_object()) {
    data[login].erase(file_id);
    if (data[login].empty())
      data.erase(login);
    write_key_store(data);
  }
}

void prune_stored_keys(const std::string &login,
                       const std::vector<file_info> &files) {
  auto data = read_key_store();
  if (!data.contains(login) || !data[login].is_object())
    return;

  std::unordered_set<std::string> existing_ids;
  for (const auto &file : files)
    existing_ids.insert(file.id);

  auto &user_keys = data[login];
  for (auto it = user_keys.begin(); it != user_keys.end();) {
    if (!existing_ids.contains(it.key()))
      it = user_keys.erase(it);
    else
      ++it;
  }
  if (user_keys.empty())
    data.erase(login);
  write_key_store(data);
}

class transfer_directory {
public:
  explicit transfer_directory(const std::filesystem::path &parent) {
    auto path = (parent / ".cw-XXXXXX").string();
    if (!mkdtemp(path.data()))
      throw std::runtime_error("Не удалось создать временную папку");
    root = path;
  }
  ~transfer_directory() {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
  }
  std::filesystem::path root;
};

std::string home_directory() {
  const char *home = std::getenv("HOME");
  return home ? home : ".";
}

} // namespace

app::app()
    : api_("127.0.0.1", "8080"), upload_path_(home_directory()),
      download_directory_(home_directory()) {}

void app::run(const std::string &message, std::function<completion()> task) {
  status_ = message;
  status_is_error_ = false;
  pending_ = std::async(std::launch::async, std::move(task));
}

void app::fail(const std::string &message) {
  status_ = message;
  status_is_error_ = true;
}

void app::poll() {
  if (!pending_.valid() ||
      pending_.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
    return;
  try {
    pending_.get()();
  } catch (const std::exception &e) {
    if (api_.consume_session_expired()) {
      sign_out();
      fail("Сессия истекла. Войдите снова.");
    } else {
      fail(e.what());
    }
  }
}

void app::refresh(const std::string &done) {
  run("Обновление списка...", [this, done]() -> completion {
    auto files = api_.list_files();
    return [this, files, done] {
      files_ = files;
      prune_stored_keys(current_login_, files_);
      status_ = done;
    };
  });
}

void app::sign_in() {
  if (login_.empty() || password_.empty()) {
    fail("Введите логин и пароль");
    return;
  }
  run("Вход...", [this, login = login_, password = password_]() -> completion {
    api_.log_in(login, password);
    return [this, login] {
      current_login_ = login;
      password_.clear();
      algorithm_ = 0;
      key_size_ = 2;
      mode_ = 1;
      padding_ = 2;
      delta_ = 1;
      show_upload_key_ = false;
      show_download_key_ = false;
      store_key_on_computer_ = false;
      authorized_ = true;
      refresh();
    };
  });
}

void app::sign_up() {
  if (login_.empty() || password_.empty()) {
    fail("Введите логин и пароль");
    return;
  }
  run("Регистрация...",
      [this, login = login_, password = password_]() -> completion {
        api_.register_user(login, password);
        return
            [this] { status_ = "Регистрация прошла успешно, теперь войдите"; };
      });
}

void app::sign_out() {
  api_.log_out();
  files_.clear();
  selected_.reset();
  upload_key_.clear();
  download_key_.clear();
  status_.clear();
  authorized_ = false;
}

void app::start_upload() {
  if (upload_path_.empty()) {
    fail("Выберите файл для загрузки");
    return;
  }
  try {
    upload_key_ = normalize_key_hex(
        upload_key_, 16 + 8 * static_cast<std::size_t>(key_size_));
  } catch (const std::exception &e) {
    fail(e.what());
    return;
  }
  if (mode_ == static_cast<int>(crypto::mode_kind::random_delta) &&
      (delta_ == 0 || delta_ > max_random_delta)) {
    fail("Delta для Random Delta должна быть в диапазоне от 1 до 2^64 - 1");
    return;
  }

  encryption_settings settings;
  settings.algorithm = static_cast<crypto::algorithm>(algorithm_);
  settings.key_size = 16 + 8 * static_cast<std::size_t>(key_size_);
  settings.mode = static_cast<crypto::mode_kind>(mode_);
  settings.padding = static_cast<crypto::padding_kind>(padding_);
  settings.delta = delta_;

  run("Шифрование и отправка файла...",
      [this, path = std::filesystem::path(upload_path_), key = upload_key_,
       settings, save_key = store_key_on_computer_,
       login = current_login_]() -> completion {
        if (!std::filesystem::is_regular_file(path))
          throw std::runtime_error("Выберите обычный файл");
        transfer_directory temp(std::filesystem::temp_directory_path());
        auto packed = temp.root / "packed";
        std::ifstream plain(path, std::ios::binary);
        std::ofstream output(packed, std::ios::binary);
        output.exceptions(std::ios::failbit | std::ios::badbit);
        const auto started = std::chrono::steady_clock::now();
        encrypt_file(plain, output, std::filesystem::file_size(path), key,
                     settings);
        output.close();
        const auto elapsed = std::chrono::duration<double, std::milli>(
                                 std::chrono::steady_clock::now() - started)
                                 .count();
        const auto file_id = api_.upload(path.filename().string(), packed);
        if (save_key) {
          store_key(login, file_id, key);
        }
        return [this, elapsed, save_key] {
          upload_key_.clear();
          status_ = "Файл зашифрован и загружен";
          if (save_key)
            status_ += ". Ключ сохранён на этом компьютере";
          status_ += ". Время шифрования: " + std::to_string(elapsed) + " мс";
          refresh(status_);
        };
      });
}

void app::start_download() {
  if (!selected_) {
    return;
  }
  if (download_key_.empty()) {
    fail("Введите ключ расшифрования");
    return;
  }
  const std::filesystem::path directory = download_directory_;
  std::error_code error;
  if (!std::filesystem::is_directory(directory, error)) {
    fail("Папка для сохранения не найдена");
    return;
  }

  const auto target =
      directory / std::filesystem::path(selected_->path).filename();
  run("Скачивание и расшифровка файла...",
      [this, id = selected_->id, target, key = download_key_]() -> completion {
        if (std::filesystem::exists(target)) {
          throw std::runtime_error("Файл уже существует: " + target.string());
        }
        transfer_directory temp(target.parent_path());
        auto packed = temp.root / "packed";
        api_.download(id, packed);
        std::ifstream input(packed, std::ios::binary);
        auto plain = temp.root / "plain";
        std::ofstream output(plain, std::ios::binary);
        output.exceptions(std::ios::failbit | std::ios::badbit);
        const auto started = std::chrono::steady_clock::now();
        decrypt_file(input, output, key);
        output.close();
        const auto elapsed = std::chrono::duration<double, std::milli>(
                                 std::chrono::steady_clock::now() - started)
                                 .count();
        std::filesystem::create_hard_link(plain, target);
        return [this, target, elapsed] {
          download_key_.clear();
          status_ = "Файл расшифрован и сохранён: " + target.string() +
                    ". Время расшифрования: " + std::to_string(elapsed) + " мс";
        };
      });
}

void app::draw() {
  poll();
  if (!pending_.valid() && authorized_ && api_.session_expired()) {
    sign_out();
    fail("Сессия истекла. Войдите снова.");
  }

  const auto *viewport = ImGui::GetMainViewport();
  ImGui::SetNextWindowPos(viewport->WorkPos);
  ImGui::SetNextWindowSize(viewport->WorkSize);
  ImGui::Begin("main", nullptr, ImGuiWindowFlags_NoDecoration);

  ImGui::BeginDisabled(pending_.valid());
  if (authorized_) {
    draw_upload();
    if (authorized_) {
      draw_files();
    }
  } else {
    draw_auth();
  }
  ImGui::EndDisabled();

  ImGui::Separator();
  if (status_is_error_) {
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.4f, 0.4f, 1.0f));
    ImGui::TextWrapped("%s", status_.c_str());
    ImGui::PopStyleColor();
  } else {
    ImGui::TextWrapped("%s", status_.c_str());
  }

  draw_dialogs();
  ImGui::End();
}

void app::draw_auth() {
  ImGui::TextUnformatted("Вход в хранилище");
  ImGui::InputText("Логин", &login_);
  ImGui::InputText("Пароль", &password_, ImGuiInputTextFlags_Password);

  if (ImGui::Button("Войти")) {
    sign_in();
  }
  ImGui::SameLine();
  if (ImGui::Button("Зарегистрироваться")) {
    sign_up();
  }
}

void app::draw_upload() {
  ImGui::Text("Вы вошли как %s", current_login_.c_str());
  ImGui::SameLine();
  if (ImGui::Button("Выйти")) {
    sign_out();
    return;
  }

  ImGui::SeparatorText("Загрузка файла");
  ImGui::InputText("Файл", &upload_path_);
  ImGui::SameLine();
  if (ImGui::Button("Обзор...##upload")) {
    browse_target_ = browse_target::upload_file;
    browser_.open(file_browser::kind::file, upload_path_);
  }

  combo("Алгоритм", algorithm_, algorithms);
  combo("Размер ключа", key_size_, key_sizes);
  combo("Режим", mode_, modes);
  if (mode_ == static_cast<int>(crypto::mode_kind::random_delta)) {
    ImGui::InputScalar("Delta", ImGuiDataType_U64, &delta_);
    ImGui::TextDisabled("Допустимый диапазон: от 1 до 2^64 - 1.");
  }
  combo("Набивка", padding_, paddings);
  ImGui::SetNextItemWidth(500.0f);
  ImGui::InputText("Ключ", &upload_key_,
                   show_upload_key_ ? ImGuiInputTextFlags_None
                                    : ImGuiInputTextFlags_Password);
  ImGui::SameLine();
  if (ImGui::Button("Сгенерировать ключ")) {
    try {
      const std::size_t selected_key_size =
          16 + 8 * static_cast<std::size_t>(key_size_);
      upload_key_ = generate_key(selected_key_size);
      status_ =
          "Создан случайный ключ: " + std::to_string(selected_key_size * 8) +
          " бит.";
      status_is_error_ = false;
    } catch (const std::exception &e) {
      fail(e.what());
    }
  }
  ImGui::SameLine();
  ImGui::Checkbox("Показать", &show_upload_key_);
  ImGui::Checkbox("Хранить ключ на компьютере?", &store_key_on_computer_);

  if (ImGui::Button("Зашифровать и загрузить")) {
    start_upload();
  }
}

void app::draw_files() {
  ImGui::SeparatorText("Файлы на сервере");
  if (ImGui::Button("Обновить")) {
    refresh();
  }

  if (!ImGui::BeginTable("files", 3,
                         ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg)) {
    return;
  }
  ImGui::TableSetupColumn("Путь", ImGuiTableColumnFlags_WidthStretch);
  ImGui::TableSetupColumn("Размер, байт", ImGuiTableColumnFlags_WidthFixed,
                          130.0f);
  ImGui::TableSetupColumn("Действия", ImGuiTableColumnFlags_WidthFixed, 190.0f);
  ImGui::TableHeadersRow();

  for (const auto &file : files_) {
    ImGui::PushID(file.id.c_str());
    ImGui::TableNextColumn();
    ImGui::TextUnformatted(file.path.c_str());
    ImGui::TableNextColumn();
    ImGui::Text("%llu", static_cast<unsigned long long>(file.size));
    ImGui::TableNextColumn();
    if (ImGui::SmallButton("Скачать")) {
      selected_ = file;
      download_key_.clear();
      show_download_key_ = false;
      try {
        if (const auto saved = load_key(current_login_, file.id)) {
          download_key_ = *saved;
        }
      } catch (const std::exception &e) {
        fail(e.what());
      }
      download_requested_ = true;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Удалить")) {
      selected_ = file;
      delete_requested_ = true;
    }
    ImGui::PopID();
  }
  ImGui::EndTable();
}

void app::draw_dialogs() {
  draw_download_dialog();
  draw_delete_dialog();

  if (browse_target_ == browse_target::upload_file) {
    if (const auto chosen = browser_.draw()) {
      upload_path_ = chosen->string();
      browse_target_ = browse_target::none;
    }
  }
}

void app::draw_download_dialog() {
  if (download_requested_) {
    ImGui::OpenPopup("Скачивание файла");
    download_requested_ = false;
  }
  ImGui::SetNextWindowSize(ImVec2(560.0f, 0.0f), ImGuiCond_Appearing);
  if (!ImGui::BeginPopupModal("Скачивание файла", nullptr,
                              ImGuiWindowFlags_AlwaysAutoResize)) {
    return;
  }

  const bool busy = pending_.valid();
  ImGui::Text("Файл: %s", selected_ ? selected_->path.c_str() : "");
  ImGui::InputText("Ключ", &download_key_,
                   show_download_key_ ? ImGuiInputTextFlags_None
                                      : ImGuiInputTextFlags_Password);
  ImGui::Checkbox("Показать ключ", &show_download_key_);
  ImGui::InputText("Папка", &download_directory_);
  ImGui::SameLine();
  if (ImGui::Button("Обзор...##download")) {
    browse_target_ = browse_target::download_directory;
    browser_.open(file_browser::kind::directory, download_directory_);
  }

  ImGui::BeginDisabled(busy);
  if (ImGui::Button("Скачать и расшифровать")) {
    start_download();
    ImGui::CloseCurrentPopup();
  }
  ImGui::EndDisabled();
  ImGui::SameLine();
  if (ImGui::Button("Отмена")) {
    ImGui::CloseCurrentPopup();
  }

  if (browse_target_ == browse_target::download_directory) {
    if (const auto chosen = browser_.draw()) {
      download_directory_ = chosen->string();
      browse_target_ = browse_target::none;
    }
  }
  ImGui::EndPopup();
}

void app::draw_delete_dialog() {
  if (delete_requested_) {
    ImGui::OpenPopup("Удаление файла");
    delete_requested_ = false;
  }
  if (!ImGui::BeginPopupModal("Удаление файла", nullptr,
                              ImGuiWindowFlags_AlwaysAutoResize)) {
    return;
  }

  ImGui::Text("Удалить файл %s с сервера?",
              selected_ ? selected_->path.c_str() : "");
  ImGui::BeginDisabled(pending_.valid());
  if (ImGui::Button("Удалить") && selected_) {
    run("Удаление файла...", [this, id = selected_->id]() -> completion {
      api_.remove(id);
      erase_stored_key(current_login_, id);
      return [this] { refresh("Файл удалён"); };
    });
    ImGui::CloseCurrentPopup();
  }
  ImGui::EndDisabled();
  ImGui::SameLine();
  if (ImGui::Button("Отмена")) {
    ImGui::CloseCurrentPopup();
  }
  ImGui::EndPopup();
}

} // namespace client
