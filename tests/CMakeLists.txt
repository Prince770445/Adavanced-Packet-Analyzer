# Unit + integration tests (doctest) and CTest-driven CLI/regression tests.
add_executable(apa_tests
    unit/main.cpp
    unit/test_core.cpp
    unit/test_capture.cpp
    unit/test_parsers.cpp
    unit/test_app_parsers.cpp
    unit/test_flows.cpp
    unit/test_dpi_filtering.cpp
    unit/test_engine.cpp
)
target_link_libraries(apa_tests PRIVATE apa::core)
target_include_directories(apa_tests PRIVATE unit)
apa_set_warnings(apa_tests)
apa_set_static_runtime(apa_tests)
apa_enable_sanitizers(apa_tests)
set_target_properties(apa_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

set(APA_FIXTURE_DIR "${CMAKE_SOURCE_DIR}/tests/fixtures")

add_test(NAME unit_tests COMMAND apa_tests --no-intro WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
set_tests_properties(unit_tests PROPERTIES ENVIRONMENT "APA_FIXTURES=${APA_FIXTURE_DIR}")

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND AND APA_BUILD_CLI)
    add_test(NAME fixtures_are_deterministic
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/scripts/verify_fixtures.py" "${APA_FIXTURE_DIR}"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
    add_test(NAME cli_integration
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/integration/run_cli_tests.py" "$<TARGET_FILE:packet_analyzer>" "${APA_FIXTURE_DIR}" "${CMAKE_BINARY_DIR}/test-output"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
    add_test(NAME regression_goldens
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/regression/check_goldens.py" "$<TARGET_FILE:packet_analyzer>" "${APA_FIXTURE_DIR}" "${CMAKE_SOURCE_DIR}/tests/regression/expected.json"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
endif()

if(APA_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()
