# Core analysis library: everything except the user interfaces.
set(APA_CORE_SOURCES
    core/ip_address.cpp
    core/timestamp.cpp
    core/logger.cpp
    core/sanitize.cpp
    core/file_util.cpp

    capture/capture_reader.cpp
    capture/pcap_reader.cpp
    capture/pcapng_reader.cpp
    capture/pcap_writer.cpp
    capture/live_capture.cpp

    parsers/protocol.cpp
    parsers/packet_parser.cpp
    parsers/tls_parser.cpp
    parsers/http_parser.cpp
    parsers/dns_parser.cpp
    parsers/misc_parsers.cpp
    parsers/app_detector.cpp

    flows/flow_table.cpp
    flows/tcp_reassembler.cpp

    dpi/signature_db.cpp
    dpi/classifier.cpp

    filtering/rule.cpp
    filtering/rule_engine.cpp

    analytics/statistics.cpp

    engine/worker.cpp
    engine/sink.cpp
    engine/analysis_session.cpp

    reporting/text_report.cpp
    reporting/structured_report.cpp
    reporting/html_report.cpp
)

add_library(apa_core STATIC ${APA_CORE_SOURCES})
add_library(apa::core ALIAS apa_core)

target_include_directories(apa_core
    PUBLIC
        "${CMAKE_SOURCE_DIR}/include"
        "${CMAKE_BINARY_DIR}/generated"
)
target_link_libraries(apa_core PUBLIC Threads::Threads apa_third_party)
if(WIN32)
    target_link_libraries(apa_core PUBLIC ws2_32)
else()
    target_link_libraries(apa_core PUBLIC ${CMAKE_DL_LIBS})
endif()

apa_set_warnings(apa_core)
apa_set_hardening(apa_core)
apa_enable_sanitizers(apa_core)
