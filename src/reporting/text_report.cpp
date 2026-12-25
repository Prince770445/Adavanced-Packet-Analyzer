// SPDX-License-Identifier: MIT
#include <algorithm>
#include <cstdio>
#include <sstream>

#include "apa/core/file_util.hpp"
#include "apa/core/sanitize.hpp"
#include "apa/reporting/report.hpp"

namespace apa {

std::vector<std::pair<IpAddress, EndpointStats>> topEndpoints(const CaptureStatistics& stats, bool by_sent, std::size_t n) {
    std::vector<std::pair<IpAddress, EndpointStats>> v(stats.endpoints.begin(), stats.endpoints.end());
    std::sort(v.begin(), v.end(), [by_sent](const auto& a, const auto& b) {
        const uint64_t x = by_sent ? a.second.bytes_sent : a.second.bytes_received;
        const uint64_t y = by_sent ? b.second.bytes_sent : b.second.bytes_received;
        if (x != y) return x > y;
        return a.first < b.first;
    });
    if (v.size() > n) v.resize(n);
    return v;
}

std::vector<const ApplicationStats*> sortedApplications(const CaptureStatistics& stats) {
    std::vector<const ApplicationStats*> v;
    for (const auto& [name, app] : stats.applications) v.push_back(&app);
    std::sort(v.begin(), v.end(), [](const ApplicationStats* a, const ApplicationStats* b) {
        if (a->bytes != b->bytes) return a->bytes > b->bytes;
        return a->name < b->name;
    });
    return v;
}

namespace {

std::string pct(uint64_t part, uint64_t total) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%5.1f%%", total ? 100.0 * static_cast<double>(part) / static_cast<double>(total) : 0.0);
    return buf;
}

std::string pad(const std::string& s, std::size_t width, bool right = false) {
    if (s.size() >= width) return s;
    return right ? std::string(width - s.size(), ' ') + s : s + std::string(width - s.size(), ' ');
}

// Left-aligned cell that never exceeds its column: longer text is cut with an ellipsis.
std::string cell(const std::string& s, std::size_t width) {
    if (s.size() <= width) return pad(s, width);
    if (width < 4) return s.substr(0, width);
    return s.substr(0, width - 4) + "... ";
}

std::string line(char c = '-', std::size_t n = 78) { return std::string(n, c); }

void protocolTable(std::ostringstream& out, const char* title, const std::map<Protocol, Counter>& table, uint64_t total_packets) {
    if (table.empty()) return;
    out << title << "\n";
    std::vector<std::pair<Protocol, Counter>> rows(table.begin(), table.end());
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
    for (const auto& [proto, c] : rows) {
        out << "  " << pad(protocolName(proto), 16) << pad(std::to_string(c.packets), 12, true) << " packets " << pct(c.packets, total_packets)
            << "  " << pad(formatBytes(c.bytes), 12, true) << "\n";
    }
}

}  // namespace

std::string renderTextSummary(const AnalysisResult& r, const ReportOptions& options) {
    const CaptureStatistics& s = r.stats;
    std::ostringstream out;
    out << line('=') << "\n" << options.title << "\n" << line('=') << "\n";
    out << "Format:           " << captureFormatName(r.file_info.format) << (r.file_info.nanosecond_resolution ? " (nanosecond timestamps)" : "")
        << ", link type " << linkTypeName(r.file_info.link_type) << ", " << formatBytes(r.file_info.file_size) << "\n";
    out << "Packets:          " << s.packets << " (" << formatBytes(s.bytes) << " on the wire)\n";
    if (s.packets) {
        out << "Capture time:     " << s.first_timestamp.toIsoString() << " .. " << s.last_timestamp.toIsoString() << " UTC\n";
        out << "Duration:         " << formatDuration(s.durationSeconds()) << "  (" << std::fixed;
        char buf[64];
        std::snprintf(buf, sizeof buf, "%.1f packets/s, %s", s.packetsPerSecond(), formatRate(s.bytesPerSecond()).c_str());
        out << buf << ")\n";
    }
    out << "Flows:            " << s.flows_created << " total, " << s.flows_active << " still open at end of capture\n";
    out << "Unique addresses: " << s.uniqueAddresses() << "\n";
    out << "Applications:     " << (s.applications.count("") ? s.applications.size() - 1 : s.applications.size()) << " identified\n";
    out << "TLS Client Hello: " << s.tls_client_hellos << (s.tls_ech ? " (" + std::to_string(s.tls_ech) + " with Encrypted Client Hello)" : "") << "\n";
    out << "DNS:              " << s.dns_queries << " queries, " << s.dns_responses << " responses\n";
    out << "TCP anomalies:    " << s.retransmissions << " retransmissions, " << s.out_of_order << " out-of-order segments, " << s.fragments << " IP fragments\n";
    out << "Parser warnings:  " << s.packets_with_warnings << " packets, " << s.truncated_packets << " sliced by the capture\n";
    if (!r.output_path.empty()) {
        out << "Filtering:        " << s.retained_packets << " retained, " << s.excluded_packets << " excluded (" << formatBytes(s.excluded_bytes) << ")"
            << (r.two_pass ? " [two-pass: whole connections]" : " [streaming]") << "\n";
        out << "Output file:      " << r.output_path << " (" << r.output_packets << " packets)\n";
    } else if (!r.filter_stats.per_rule.empty()) {
        out << "Filtering:        " << s.retained_packets << " retained, " << s.excluded_packets << " excluded (" << formatBytes(s.excluded_bytes) << ")"
            << (r.two_pass ? " [two-pass: whole connections]" : " [streaming]") << " - no output file written\n";
    }
    char tbuf[64];
    std::snprintf(tbuf, sizeof tbuf, "%.3f s", r.elapsed_seconds);
    out << "Processing:       " << tbuf << " with " << r.threads_used << " worker thread" << (r.threads_used == 1 ? "" : "s") << (r.two_pass ? ", 2 passes" : "") << "\n";
    if (r.cancelled) out << "STATUS:           cancelled - results are partial\n";
    for (const auto& w : r.warnings) out << "Warning:          " << sanitizeForDisplay(w, 300) << "\n";
    return out.str();
}

std::string renderTextProtocols(const AnalysisResult& r) {
    std::ostringstream out;
    const auto& s = r.stats;
    out << line() << "\nProtocol distribution (" << s.packets << " packets)\n" << line() << "\n";
    protocolTable(out, "Link layer", s.link_protocols, s.packets);
    protocolTable(out, "Network layer", s.network_protocols, s.packets);
    protocolTable(out, "Transport layer", s.transport_protocols, s.packets);
    protocolTable(out, "Highest identified protocol", s.app_protocols, s.packets);
    if (!s.warning_counts.empty()) {
        out << "Parser warnings\n";
        for (const auto& [name, c] : s.warning_counts) out << "  " << pad(name, 26) << pad(std::to_string(c.packets), 10, true) << " occurrences\n";
    }
    out << "Packet sizes\n";
    for (std::size_t i = 0; i < s.size_histogram.size(); ++i)
        out << "  " << pad(CaptureStatistics::sizeBucketLabel(i), 12) << pad(std::to_string(s.size_histogram[i]), 12, true) << " " << pct(s.size_histogram[i], s.packets) << "\n";
    return out.str();
}

std::string renderTextApplications(const AnalysisResult& r) {
    std::ostringstream out;
    const auto& s = r.stats;
    out << line() << "\nApplications (classification by SNI / Host / DNS / port evidence)\n" << line() << "\n";
    out << pad("Application", 24) << pad("Category", 24) << pad("Packets", 10, true) << pad("Bytes", 12, true) << pad("Flows", 8, true) << "  Confirmed/Inferred\n";
    for (const ApplicationStats* a : sortedApplications(s)) {
        const std::string name = a->name.empty() ? "(unknown)" : a->name;
        out << pad(name, 24) << pad(a->category, 24) << pad(std::to_string(a->packets), 10, true) << pad(formatBytes(a->bytes), 12, true)
            << pad(std::to_string(a->flows), 8, true) << "  " << a->confirmed_flows << "/" << a->inferred_flows << "\n";
    }
    if (!s.server_names.empty()) {
        out << "\nTop server names (TLS SNI / HTTP Host)\n";
        std::vector<std::pair<std::string, uint64_t>> names(s.server_names.begin(), s.server_names.end());
        std::sort(names.begin(), names.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
        for (std::size_t i = 0; i < names.size() && i < 20; ++i) out << "  " << pad(names[i].first, 50) << pad(std::to_string(names[i].second), 8, true) << " packets\n";
    }
    if (!s.dns_names.empty()) {
        out << "\nTop DNS names\n";
        std::vector<std::pair<std::string, uint64_t>> names(s.dns_names.begin(), s.dns_names.end());
        std::sort(names.begin(), names.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
        for (std::size_t i = 0; i < names.size() && i < 20; ++i) out << "  " << pad(names[i].first, 50) << pad(std::to_string(names[i].second), 8, true) << "\n";
    }
    return out.str();
}

std::string renderTextFlows(const AnalysisResult& r, std::size_t max_rows) {
    std::ostringstream out;
    out << line() << "\nFlows (" << r.flows.size() << ")\n" << line() << "\n";
    out << pad("#", 6, true) << " " << pad("Initiator", 46) << pad("Responder", 46) << pad("Proto", 8) << pad("App", 18) << pad("Pkts", 7, true) << pad("Bytes", 11, true) << pad("Dur", 9, true) << " State\n";
    std::size_t n = 0;
    for (const auto& f : r.flows) {
        if (max_rows && n++ >= max_rows) { out << "  ... " << (r.flows.size() - max_rows) << " more\n"; break; }
        const std::string ini = f.initiator.toString() + ":" + std::to_string(f.initiator_port);
        const std::string rsp = f.responder.toString() + ":" + std::to_string(f.responder_port);
        std::string app = f.classification.known() ? f.classification.application : "-";
        if (f.classification.known()) app += f.classification.confidence == Confidence::Confirmed ? " (C)" : " (I)";
        out << pad(std::to_string(f.id), 6, true) << " " << pad(ini, 46) << pad(rsp, 46) << pad(protocolName(f.app_protocol != Protocol::Unknown ? f.app_protocol : f.transport), 8)
            << pad(app, 18) << pad(std::to_string(f.packets()), 7, true) << pad(formatBytes(f.bytes()), 11, true) << pad(formatDuration(f.durationSeconds()), 9, true)
            << " " << (f.transport == Protocol::Tcp ? tcpConnStateName(f.tcp_state) : (f.active ? "open" : "done"));
        if (!f.server_name.empty()) out << "  " << f.server_name;
        else if (!f.dns_query.empty()) out << "  dns:" << f.dns_query;
        out << "\n";
    }
    return out.str();
}

std::string renderTextPackets(const AnalysisResult& r, std::size_t max_rows) {
    std::ostringstream out;
    out << line() << "\nPackets (" << r.packets.size() << (r.packet_index_truncated ? "+" : "") << ")\n" << line() << "\n";
    out << pad("No.", 7, true) << " " << pad("Time", 20) << pad("Source", 40) << pad("Destination", 40) << pad("Proto", 10) << pad("App", 14) << pad("Len", 6, true) << " Info\n";
    std::size_t n = 0;
    for (const auto& p : r.packets) {
        if (max_rows && n++ >= max_rows) { out << "  ... " << (r.packets.size() - max_rows) << " more\n"; break; }
        std::string src = p.src.isValid() ? p.src.toString() : "-";
        std::string dst = p.dst.isValid() ? p.dst.toString() : "-";
        if (p.src_port || p.dst_port) { src += ":" + std::to_string(p.src_port); dst += ":" + std::to_string(p.dst_port); }
        std::string app = p.application.empty() ? "" : p.application;
        std::string decision;
        if (!p.retained) {
            decision = "[EXCLUDED";
            if (p.rule_index >= 0 && static_cast<std::size_t>(p.rule_index) < r.filter_stats.per_rule.size()) decision += " by " + r.filter_stats.per_rule[static_cast<std::size_t>(p.rule_index)].rule_id;
            decision += "] ";
        }
        out << pad(std::to_string(p.index), 7, true) << " " << pad(p.timestamp.toIsoString().substr(11, 18), 20) << pad(src, 40) << pad(dst, 40)
            << pad(protocolName(p.protocol), 10) << pad(app, 14) << pad(std::to_string(p.length), 6, true) << " " << decision << p.info << "\n";
    }
    return out.str();
}

std::string renderTextFilterStats(const AnalysisResult& r) {
    std::ostringstream out;
    const auto& f = r.filter_stats;
    if (f.per_rule.empty()) return out.str();
    out << line() << "\nFilter rules (evaluated " << f.evaluated << " packets; retained " << f.retained << " / excluded " << f.excluded << ")\n" << line() << "\n";
    // Column width follows the longest "id (name)" label, capped so the table stays within 78 columns.
    std::size_t label_width = 16;
    for (const auto& rs : f.per_rule) label_width = std::max(label_width, rs.rule_id.size() + rs.rule_name.size() + 4);
    label_width = std::min<std::size_t>(label_width, 48);
    out << pad("Rule", label_width) << pad("Action", 8) << pad("Packets", 10, true) << pad("Bytes", 12, true) << "\n";
    for (const auto& rs : f.per_rule)
        out << cell(rs.rule_id + " (" + rs.rule_name + ")", label_width) << pad(ruleActionName(rs.action), 8) << pad(std::to_string(rs.packets), 10, true) << pad(formatBytes(rs.bytes), 12, true) << "\n";
    out << pad("(default action)", label_width) << pad("", 8) << pad(std::to_string(f.default_action_hits), 10, true) << "\n";
    return out.str();
}

Status writeReportFile(const std::string& path, const std::string& content, bool overwrite) {
    if (!overwrite && fileExists(path)) return failStatus(ErrorCode::OutputExists, "file already exists: " + path);
    if (!writeTextFile(path, content)) return failStatus(ErrorCode::IoError, "cannot write: " + path);
    return okStatus();
}

}  // namespace apa
