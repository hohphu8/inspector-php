cmake_minimum_required(VERSION 3.20)
project(inspectord VERSION 0.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(INSPECTOR_ENABLE_SANITIZERS "Enable ASan and UBSan for C++ targets" OFF)
option(INSPECTOR_BUILD_TESTS "Build C++ unit tests" ON)

add_subdirectory(core)
add_subdirectory(cli)
add_subdirectory(daemon)
add_subdirectory(benchmarks)

if(INSPECTOR_BUILD_TESTS)
    enable_testing()
    add_test(NAME inspector_core_test COMMAND inspector_core_test)
    add_test(NAME inspectord_test COMMAND inspectord_test)
endif()
