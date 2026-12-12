cmake_minimum_required(VERSION 3.18)
project(realexe LANGUAGES C)

add_library(realexe SHARED
    src/init.c
    src/hooks_path.c
    src/hooks_file.c
    src/hooks_exec.c
)

target_compile_options(realexe PRIVATE
    -Wall
    -Wextra
    -O2
    -U_FORTIFY_SOURCE
    -fvisibility=hidden
)

target_link_libraries(realexe PRIVATE dl)
