// SPDX-License-Identifier: MIT
// JSON and CSV report writers.
#include <algorithm>
#include <nlohmann/json.hpp>
#include <sstream>

#include "apa/core/file_util.hpp"
#include "apa/core/sanitize.hpp"
#include "apa/core/version.hpp"
#include "apa/reporting/report.hpp"

namespace apa {

using nlohmann::json;

namespace {

json protocolMap(const std::map<Protocol, Counter>& m) {
    json out = json::object();
    for (const auto& [p, c] : m) out[protocolName(p)] = {{"packets", c.packets}, {"bytes", c.bytes}};
    return out;
}

json classificationJson(const Classification& c) {
    return {{"application", c.application}, {"category", c.category}, {"confidence", confidenceName(c.confidence)},
            {"evidence", evidenceKindName(c.evidence)}, {"evidence_detail", c.evidence_detail}};
}

}  // namespace

std::string renderJsonReport(const AnalysisResult& r, const ReportOptions& options) {
    const CaptureStatistics& s = r.stats;
    json doc;
    doc["generator"] = {{"name", APA_PRODUCT_NAME}, {"version", APA_VERSION_STRING}};
    doc["title"] = options.title;
    doc["privacy_notice"] = "This report may contain IP addresses, host names and other network metadata. Handle it as sensitive data.";
    doc["capture"] = {
        {"format", captureFormatName(r.file_info.format)},
        {"link_type", linkTypeName(r.file_info.link_type)},
        {"nanosecond_resolution", r.file_info.nanosecond_resolution},
        {"file_size", r.file_info.file_size},
        {"snaplen", r.file_info.snaplen},
        {"interfaces", r.file_info.interfaces.size()},
        {"truncated", r.input_truncated},
        {"corrupt", r.input_corrupt},
        {"input_message", r.input_message},
    };
    doc["summary"] = {
        {"packets", s.packets}, {"bytes", s.bytes}, {"captured_bytes", s.captured_bytes},
        {"first_timestamp", s.packets ? s.first_timestamp.toIsoString() : ""},
        {"last_timestamp", s.packets ? s.last_timestamp.toIsoString() : ""},
        {"duration_seconds", s.durationSeconds()}, {"packets_per_second", s.packetsPerSecond()}, {"bytes_per_second", s.bytesPerSecond()},
        {"flows", s.flows_created}, {"flows_active_at_end", s.flows_active}, {"unique_addresses", s.uniqueAddresses()},
        {"retransmissions", s.retransmissions}, {"out_of_order", s.out_of_order}, {"fragments", s.fragments},
        {"dns_queries", s.dns_queries}, {"dns_responses", s.dns_responses}, {"tls_client_hellos", s.tls_client_hellos}, {"tls_encrypted_client_hello", s.tls_ech},
        {"packets_with_warnings", s.packets_with_warnings}, {"truncated_packets", s.truncated_packets},
        {"retained_packets", s.retained_packets}, {"excluded_packets", s.excluded_packets}, {"retained_bytes", s.retained_bytes}, {"excluded_bytes", s.excluded_bytes},
        {"elapsed_seconds", r.elapsed_seconds}, {"threads", r.threads_used}, {"two_pass_filtering", r.two_pass}, {"cancelled", r.cancelled},
    };
    doc["protocols"] = {{"link", protocolMap(s.link_protocols)}, {"network", protocolMap(s.network_protocols)}, {"transport", protocolMap(s.transport_protocols)}, {"application", protocolMap(s.app_protocols)}};
    json apps = json::array();
    for (const ApplicationStats* a : sortedApplications(s)) {
        apps.push_back({{"name", a->name.empty() ? "unknown" : a->name}, {"category", a->category}, {"packets", a->packets}, {"bytes", a->bytes},
                        {"flows", a->flows}, {"confirmed_flows", a->confirmed_flows}, {"inferred_flows", a->inferred_flows},
                        {"upload_bytes", a->upload_bytes}, {"download_bytes", a->download_bytes}});
    }
    doc["applications"] = apps;
    json top_src = json::array(), top_dst = json::array();
    for (const auto& [ip, e] : topEndpoints(s, true, options.top_n)) top_src.push_back({{"address", ip.toString()}, {"packets", e.packets_sent}, {"bytes", e.bytes_sent}});
    for (const auto& [ip, e] : topEndpoints(s, false, options.top_n)) top_dst.push_back({{"address", ip.toString()}, {"packets", e.packets_received}, {"bytes", e.bytes_received}});
    doc["top_sources"] = top_src;
    doc["top_destinations"] = top_dst;
    json hist = json::array();
    for (std::size_t i = 0; i < s.size_histogram.size(); ++i) hist.push_back({{"range", CaptureStatistics::sizeBucketLabel(i)}, {"packets", s.size_histogram[i]}});
    doc["packet_sizes"] = hist;
    json timeline = json::array();
    for (const auto& b : s.timeline) timeline.push_back({{"t", b.start_seconds}, {"packets", b.packets}, {"bytes", b.bytes}, {"retained", b.retained_packets}, {"excluded", b.excluded_packets}});
    doc["timeline"] = {{"bucket_seconds", s.timeline_bucket_seconds}, {"buckets", timeline}};
    json warnings = json::object();
    for (const auto& [name, c] : s.warning_counts) warnings[name] = c.packets;
    doc["parser_warnings"] = warnings;
    json rules = json::array();
    for (const auto& rs : r.filter_stats.per_rule) rules.push_back({{"id", rs.rule_id}, {"name", rs.rule_name}, {"action", ruleActionName(rs.action)}, {"packets", rs.packets}, {"bytes", rs.bytes}});
    doc["filtering"] = {{"rules", rules}, {"evaluated", r.filter_stats.evaluated}, {"retained", r.filter_stats.retained}, {"excluded", r.filter_stats.excluded},
                        {"default_action_hits", r.filter_stats.default_action_hits}, {"output_file", r.output_path}, {"output_packets", r.output_packets}};
    if (options.include_flows) {
        json flows = json::array();
        for (const auto& f : r.flows) {
            flows.push_back({{"id", f.id}, {"initiator", f.initiator.toString()}, {"initiator_port", f.initiator_port}, {"responder", f.responder.toString()},
                             {"responder_port", f.responder_port}, {"transport", protocolName(f.transport)}, {"protocol", protocolName(f.app_protocol)},
                             {"classification", classificationJson(f.classification)}, {"first_seen", f.first_seen.toIsoString()}, {"last_seen", f.last_seen.toIsoString()},
                             {"duration_seconds", f.durationSeconds()}, {"packets_forward", f.packets_forward}, {"packets_reverse", f.packets_reverse},
                             {"bytes_forward", f.bytes_forward}, {"bytes_reverse", f.bytes_reverse}, {"packets_retained", f.packets_retained}, {"packets_excluded", f.packets_excluded},
                             {"retransmissions", f.retransmissions}, {"out_of_order", f.out_of_order}, {"tcp_state", tcpConnStateName(f.tcp_state)}, {"active_at_end", f.active},
                             {"server_name", f.server_name}, {"alpn", f.alpn}, {"tls_version", f.tls_version}, {"user_agent", f.user_agent}, {"dns_query", f.dns_query}, {"http", f.http_summary}});
        }
        doc["flows"] = flows;
    }
    if (options.max_packets_in_report) {
        json packets = json::array();
        for (std::size_t i = 0; i < r.packets.size() && i < options.max_packets_in_report; ++i) {
            const auto& p = r.packets[i];
            packets.push_back({{"index", p.index}, {"timestamp", p.timestamp.toIsoString()}, {"src", p.src.toString()}, {"dst", p.dst.toString()}, {"src_port", p.src_port},
                               {"dst_port", p.dst_port}, {"protocol", protocolName(p.protocol)}, {"application", p.application}, {"confidence", confidenceName(p.confidence)},
                               {"length", p.length}, {"flow", p.flow_id}, {"retained", p.retained}, {"info", p.info}});
        }
        doc["packets"] = packets;
    }
    doc["warnings"] = r.warnings;
    doc["limitations"] = json::array({
        "Application names are derived from observable metadata (TLS SNI, HTTP Host, DNS names). Encrypted payloads are never decrypted.",
        "Flows using Encrypted Client Hello, encrypted DNS, VPN tunnels or QUIC without a resolvable name can only be 'inferred' or stay unknown.",
        "Port-based evidence yields 'inferred' results only; IP addresses alone never classify a flow.",
        "Statistics cover every packet; the packet and flow lists may be truncated by the configured memory limits (see warnings).",
    });
    return doc.dump(2) + "\n";
}

std::string renderCsvPackets(const AnalysisResult& r, std::size_t max_rows) {
    std::ostringstream out;
    out << "index,timestamp_utc,epoch,source,destination,src_port,dst_port,protocol,application,confidence,length,flow_id,direction,retained,rule,retransmission,out_of_order,warnings,info\r\n";
    std::size_t n = 0;
    for (const auto& p : r.packets) {
        if (max_rows && n++ >= max_rows) break;
        std::string rule;
        if (p.rule_index >= 0 && static_cast<std::size_t>(p.rule_index) < r.filter_stats.per_rule.size()) rule = r.filter_stats.per_rule[static_cast<std::size_t>(p.rule_index)].rule_id;
        out << p.index << ',' << p.timestamp.toIsoString() << ',' << p.timestamp.toEpochString() << ',' << escapeCsv(p.src.toString()) << ',' << escapeCsv(p.dst.toString()) << ','
            << p.src_port << ',' << p.dst_port << ',' << protocolName(p.protocol) << ',' << escapeCsv(p.application) << ',' << confidenceName(p.confidence) << ',' << p.length << ','
            << p.flow_id << ',' << (p.direction == FlowDirection::Forward ? "outbound" : "inbound") << ',' << (p.retained ? "yes" : "no") << ',' << escapeCsv(rule) << ','
            << (p.retransmission ? 1 : 0) << ',' << (p.out_of_order ? 1 : 0) << ',' << static_cast<int>(p.warning_count) << ',' << escapeCsv(p.info) << "\r\n";
    }
    return out.str();
}

std::string renderCsvFlows(const AnalysisResult& r) {
    std::ostringstream out;
    out << "id,initiator,initiator_port,responder,responder_port,transport,protocol,application,category,confidence,evidence,first_seen_utc,last_seen_utc,duration_s,packets_out,packets_in,bytes_out,bytes_in,packets_retained,packets_excluded,retransmissions,out_of_order,tcp_state,active_at_end,server_name,alpn,tls_version,user_agent,dns_query,http\r\n";
    for (const auto& f : r.flows) {
        out << f.id << ',' << escapeCsv(f.initiator.toString()) << ',' << f.initiator_port << ',' << escapeCsv(f.responder.toString()) << ',' << f.responder_port << ','
            << protocolName(f.transport) << ',' << protocolName(f.app_protocol) << ',' << escapeCsv(f.classification.application) << ',' << escapeCsv(f.classification.category) << ','
            << confidenceName(f.classification.confidence) << ',' << escapeCsv(f.classification.evidence_detail) << ',' << f.first_seen.toIsoString() << ',' << f.last_seen.toIsoString() << ','
            << f.durationSeconds() << ',' << f.packets_forward << ',' << f.packets_reverse << ',' << f.bytes_forward << ',' << f.bytes_reverse << ',' << f.packets_retained << ','
            << f.packets_excluded << ',' << f.retransmissions << ',' << f.out_of_order << ',' << tcpConnStateName(f.tcp_state) << ',' << (f.active ? "yes" : "no") << ','
            << escapeCsv(f.server_name) << ',' << escapeCsv(f.alpn) << ',' << escapeCsv(f.tls_version) << ',' << escapeCsv(f.user_agent) << ',' << escapeCsv(f.dns_query) << ',' << escapeCsv(f.http_summary) << "\r\n";
    }
    return out.str();
}

std::string renderCsvApplications(const AnalysisResult& r) {
    std::ostringstream out;
    out << "application,category,packets,bytes,flows,confirmed_flows,inferred_flows,upload_bytes,download_bytes\r\n";
    for (const ApplicationStats* a : sortedApplications(r.stats))
        out << escapeCsv(a->name.empty() ? "unknown" : a->name) << ',' << escapeCsv(a->category) << ',' << a->packets << ',' << a->bytes << ',' << a->flows << ',' << a->confirmed_flows << ',' << a->inferred_flows << ',' << a->upload_bytes << ',' << a->download_bytes << "\r\n";
    return out.str();
}

std::string renderCsvProtocols(const AnalysisResult& r) {
    std::ostringstream out;
    out << "layer,protocol,packets,bytes\r\n";
    auto dump = [&](const char* layer, const std::map<Protocol, Counter>& m) {
        for (const auto& [p, c] : m) out << layer << ',' << protocolName(p) << ',' << c.packets << ',' << c.bytes << "\r\n";
    };
    dump("link", r.stats.link_protocols);
    dump("network", r.stats.network_protocols);
    dump("transport", r.stats.transport_protocols);
    dump("application", r.stats.app_protocols);
    return out.str();
}

std::string renderCsvEndpoints(const AnalysisResult& r, std::size_t max_rows) {
    std::ostringstream out;
    out << "address,packets_sent,packets_received,bytes_sent,bytes_received\r\n";
    std::vector<std::pair<IpAddress, EndpointStats>> v(r.stats.endpoints.begin(), r.stats.endpoints.end());
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second.bytes() > b.second.bytes(); });
    std::size_t n = 0;
    for (const auto& [ip, e] : v) {
        if (max_rows && n++ >= max_rows) break;
        out << escapeCsv(ip.toString()) << ',' << e.packets_sent << ',' << e.packets_received << ',' << e.bytes_sent << ',' << e.bytes_received << "\r\n";
    }
    return out.str();
}

Result<std::vector<std::string>> writeCsvReportSet(const AnalysisResult& r, const std::string& base_path, bool overwrite, std::size_t max_packet_rows) {
    std::string base = base_path;
    if (base.size() > 4 && toLowerAscii(base.substr(base.size() - 4)) == ".csv") base.resize(base.size() - 4);
    const std::pair<std::string, std::string> files[] = {
        {base + "_packets.csv", renderCsvPackets(r, max_packet_rows)},
        {base + "_flows.csv", renderCsvFlows(r)},
        {base + "_applications.csv", renderCsvApplications(r)},
        {base + "_protocols.csv", renderCsvProtocols(r)},
        {base + "_endpoints.csv", renderCsvEndpoints(r, 0)},
    };
    std::vector<std::string> written;
    for (const auto& [path, content] : files) {
        Status st = writeReportFile(path, content, overwrite);
        if (!st.ok()) return st;
        written.push_back(path);
    }
    return written;
}

}  // namespace apa
