add_executable(inspector-dump
    inspector_dump.cpp
)

target_link_libraries(inspector-dump PRIVATE inspector_core)
target_compile_options(inspector-dump PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)
