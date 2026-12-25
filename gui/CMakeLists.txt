# Qt 6 graphical application (Widgets + Charts). LGPL v3 Qt libraries are linked dynamically.
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

add_executable(packet_analyzer_gui WIN32 MACOSX_BUNDLE
    main.cpp
    app_context.cpp
    theme.cpp
    analysis_worker.cpp
    models.cpp
    packet_inspector.cpp
    pages_dashboard.cpp
    pages_packets.cpp
    pages_flows_apps.cpp
    pages_analytics.cpp
    pages_rules.cpp
    pages_settings.cpp
    main_window.cpp
    # headers with Q_OBJECT must be listed for AUTOMOC
    app_context.hpp
    analysis_worker.hpp
    models.hpp
    packet_inspector.hpp
    pages.hpp
    main_window.hpp
    resources.qrc
)
target_link_libraries(packet_analyzer_gui PRIVATE apa::core Qt6::Widgets Qt6::Charts)
target_include_directories(packet_analyzer_gui PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
apa_set_warnings(packet_analyzer_gui)
apa_set_hardening(packet_analyzer_gui)
apa_set_static_runtime(packet_analyzer_gui)
set_target_properties(packet_analyzer_gui PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
install(TARGETS packet_analyzer_gui RUNTIME DESTINATION bin BUNDLE DESTINATION .)

# Automated GUI smoke test (offscreen): opens a sample capture, renders every page,
# exercises the exports. Registered only when tests are enabled.
if(APA_BUILD_TESTS)
    get_target_property(_qt_core_location Qt6::Core LOCATION)
    get_filename_component(_qt_bin_dir "${_qt_core_location}" DIRECTORY)
    add_test(NAME gui_smoke
        COMMAND packet_analyzer_gui --self-test "${CMAKE_BINARY_DIR}/test-output/gui" "${CMAKE_SOURCE_DIR}/samples/basic_dpi.pcap"
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
    set_tests_properties(gui_smoke PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${_qt_bin_dir};QT_QPA_PLATFORM=set:offscreen"
        TIMEOUT 120)
endif()
