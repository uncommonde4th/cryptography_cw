cmake_minimum_required(VERSION 3.20)
project(crypto_coursework LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT MSVC)
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

find_package(Boost REQUIRED)
find_package(Threads REQUIRED)
enable_testing()
find_package(nlohmann_json REQUIRED)

add_subdirectory(crypto)
add_subdirectory(tests)
add_subdirectory(server)
add_subdirectory(client)
