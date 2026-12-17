add_library(crypto STATIC
    src/serpent.cpp
    src/twofish.cpp
    src/random.cpp
    src/padding.cpp
    src/cipher_mode.cpp
    src/cipher_context.cpp
)

target_include_directories(crypto PUBLIC include)
target_link_libraries(crypto PUBLIC Threads::Threads PRIVATE PkgConfig::SODIUM Boost::headers)
