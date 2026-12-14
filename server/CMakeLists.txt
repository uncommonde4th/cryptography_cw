find_package(PostgreSQL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

add_executable(server
    src/main.cpp
    src/database.cpp
    src/routes.cpp
)
target_link_libraries(server PRIVATE
    Boost::headers Threads::Threads nlohmann_json::nlohmann_json
    PostgreSQL::PostgreSQL PkgConfig::SODIUM
)
