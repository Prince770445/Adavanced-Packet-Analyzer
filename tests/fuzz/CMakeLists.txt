# Fuzz harness. With clang: -DAPA_LIBFUZZER=ON links libFuzzer (LLVMFuzzerTestOneInput).
# Otherwise a built-in deterministic mutation driver is used (runs under CTest).
option(APA_LIBFUZZER "Build the fuzz harness against libFuzzer (clang only)" OFF)

add_executable(apa_fuzz_parsers fuzz_parsers.cpp)
target_link_libraries(apa_fuzz_parsers PRIVATE apa::core)
apa_set_warnings(apa_fuzz_parsers)
apa_set_static_runtime(apa_fuzz_parsers)
set_target_properties(apa_fuzz_parsers PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
if(APA_LIBFUZZER)
    target_compile_definitions(apa_fuzz_parsers PRIVATE APA_LIBFUZZER=1)
    target_compile_options(apa_fuzz_parsers PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(apa_fuzz_parsers PRIVATE -fsanitize=fuzzer,address,undefined)
else()
    add_test(NAME fuzz_parsers_smoke COMMAND apa_fuzz_parsers 20000 "${CMAKE_SOURCE_DIR}/tests/fixtures" 1234
             WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
endif()
