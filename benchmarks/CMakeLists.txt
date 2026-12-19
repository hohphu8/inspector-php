find_package(Threads REQUIRED)

add_executable(inspector_core_bench
    core_bench.cpp
)

target_link_libraries(inspector_core_bench PRIVATE inspector_core)
target_compile_options(inspector_core_bench PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)

add_executable(inspector_fpm_load
    fpm_load.cpp
)

target_link_libraries(inspector_fpm_load PRIVATE inspector_core Threads::Threads)
target_compile_options(inspector_fpm_load PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)
