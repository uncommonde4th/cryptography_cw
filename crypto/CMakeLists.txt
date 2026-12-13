add_library(crypto STATIC
    src/serpent.cpp
    src/twofish.cpp
)

target_include_directories(crypto PUBLIC include)
