add_library(inspector_core STATIC
    src/analyzer.cpp
    src/assert_engine.cpp
    src/compare.cpp
    src/diagnosis.cpp
    src/error_analyzer.cpp
    src/http_analyzer.cpp
    src/redis_analyzer.cpp
    src/runtime.cpp
    src/socket_transport.cpp
    src/sql_analyzer.cpp
    src/symbol_table.cpp
    src/trace_codec.cpp
    src/trace_context.cpp
    src/trigger.cpp
)

target_include_directories(inspector_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

set_target_properties(inspector_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)

target_compile_options(inspector_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)

if(INSPECTOR_ENABLE_SANITIZERS)
    target_compile_options(inspector_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(inspector_core PUBLIC -fsanitize=address,undefined)
endif()

if(INSPECTOR_BUILD_TESTS)
    add_executable(inspector_core_test
        tests/core_test.cpp
    )

    target_link_libraries(inspector_core_test PRIVATE inspector_core)
    target_compile_options(inspector_core_test PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
    )
endif()
