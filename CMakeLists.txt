cmake_minimum_required(VERSION 3.21)

project(AdvancedPacketAnalyzer
    VERSION 2.0.1
    DESCRIPTION "Advanced Packet Analyzer - offline/live packet analysis with deep packet inspection"
    LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
option(APA_BUILD_CLI "Build the command-line application" ON)
option(APA_BUILD_GUI "Build the Qt 6 graphical application (auto-disabled when Qt is missing)" ON)
option(APA_BUILD_TESTS "Build unit/integration/regression tests" ON)
option(APA_BUILD_FUZZERS "Build fuzz harnesses" ON)
option(APA_BUILD_BENCHMARKS "Build benchmarks" ON)
option(APA_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(APA_ENABLE_SANITIZERS "Enable AddressSanitizer/UBSan (GCC/Clang on Linux/macOS, MSVC ASan)" OFF)
option(APA_STATIC_RUNTIME "Link the GCC/libstdc++/winpthread runtime statically (MinGW)" ON)
option(APA_DEBUG_CONTAINERS "Enable bounds-checked libstdc++ containers in Debug builds" ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS Debug Release RelWithDebInfo MinSizeRel)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(CompilerWarnings)
include(Sanitizers)

# Generated version header
configure_file(cmake/version.hpp.in "${CMAKE_BINARY_DIR}/generated/apa/core/version.hpp" @ONLY)

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# Third-party (vendored single headers, MIT licensed)
# ---------------------------------------------------------------------------
add_library(apa_third_party INTERFACE)
target_include_directories(apa_third_party SYSTEM INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/third_party")

# ---------------------------------------------------------------------------
# Components
# ---------------------------------------------------------------------------
if(APA_BUILD_TESTS)
    enable_testing()   # must precede the subdirectories that register tests
endif()

add_subdirectory(src)

if(APA_BUILD_CLI)
    add_subdirectory(apps/cli)
endif()

if(APA_BUILD_GUI)
    find_package(Qt6 COMPONENTS Widgets Charts QUIET)
    if(Qt6_FOUND)
        add_subdirectory(gui)
    else()
        message(STATUS "Qt6 Widgets/Charts not found - GUI target disabled (offline engine and CLI unaffected)")
    endif()
endif()

if(APA_BUILD_TESTS)
    add_subdirectory(tests)
endif()

if(APA_BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif()

# ---------------------------------------------------------------------------
# Install / packaging layout: bin/, config/, samples/, docs/
# ---------------------------------------------------------------------------
install(DIRECTORY config/ DESTINATION config)
install(DIRECTORY samples/ DESTINATION samples OPTIONAL)
install(FILES README.md LICENSE DESTINATION .)
install(DIRECTORY docs/ DESTINATION docs)

message(STATUS "Advanced Packet Analyzer ${PROJECT_VERSION} - ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION} - ${CMAKE_BUILD_TYPE}")
