find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)

add_library(inspectord_lib STATIC
    src/http_server.cpp
    src/server.cpp
    src/storage.cpp
)

target_include_directories(inspectord_lib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(inspectord_lib
    PUBLIC
        inspector_core
        SQLite::SQLite3
        Threads::Threads
)

target_compile_options(inspectord_lib PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)

add_executable(inspectord
    src/main.cpp
)

target_link_libraries(inspectord PRIVATE inspectord_lib)
target_compile_options(inspectord PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)

if(INSPECTOR_BUILD_TESTS)
    add_executable(inspectord_test
        tests/daemon_test.cpp
    )

    target_link_libraries(inspectord_test PRIVATE inspectord_lib)
    target_compile_options(inspectord_test PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
    )
endif()
