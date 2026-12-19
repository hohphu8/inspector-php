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
