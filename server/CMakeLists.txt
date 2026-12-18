find_package(PostgreSQL REQUIRED)

add_executable(server
    src/main.cpp
    src/database.cpp
    src/routes.cpp
)
target_include_directories(server PRIVATE include)
target_link_libraries(server PRIVATE
    Boost::headers Threads::Threads nlohmann_json::nlohmann_json
    PostgreSQL::PostgreSQL PkgConfig::SODIUM
)
add_executable(storage_tests ../tests/src/storage_tests.cpp src/routes.cpp)
target_include_directories(storage_tests PRIVATE include)
target_link_libraries(storage_tests PRIVATE Boost::headers Threads::Threads
    nlohmann_json::nlohmann_json PostgreSQL::PostgreSQL PkgConfig::SODIUM)
add_test(NAME storage COMMAND storage_tests)
