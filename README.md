# Курсовой проект по основам криптографии
## Брежнев Георгий Олегович М8О-312БВ-24

Вариант 36: Serpent, Twofish

- `crypto` - библиотека шифрования
- `server` - консольный сервер (REST, PostgreSQL)
- `client` - клиент на Dear ImGui

## Сборка

```sh
sudo pacman -S --needed base-devel cmake git boost nlohmann-json libsodium postgresql glfw mesa

sudo -iu postgres initdb -D /var/lib/postgres/data
sudo systemctl start postgresql
sudo -iu postgres createuser -s $USER
createdb cryptocw

cmake -S . -B build
cmake --build build
./build/server/server
./build/client/client
```

Настройки сервера: `CW_DATABASE`, `CW_STORAGE`, `CW_PORT`

## API

| Метод | Путь | Тело |
|---|---|---|
| POST | `/register` | `{login, password}` |
| POST | `/login` | `{login, password}`, ответ `{token}` |
| GET | `/files` | |
| POST | `/files` | байты файла, имя в `X-File-Name` |
| GET | `/files/{id}` | |
| DELETE | `/files/{id}` | |


## Проверка

```sh
ctest --test-dir build --output-on-failure
```

