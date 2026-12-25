// SPDX-License-Identifier: MIT
// Self-contained HTML report (inline CSS + SVG charts, no external resources, no scripts).
#include <algorithm>
#include <sstream>

#include "apa/core/sanitize.hpp"
#include "apa/core/version.hpp"
#include "apa/reporting/report.hpp"

namespace apa {

namespace {

std::string h(std::string_view s) { return escapeHtml(sanitizeForDisplay(s, 300)); }

std::string fmt(double v, int decimals = 1) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*f", decimals, v);
    return buf;
}

const char* kPalette[] = {"#2563eb", "#16a34a", "#f59e0b", "#dc2626", "#7c3aed", "#0891b2", "#db2777", "#65a30d", "#ea580c", "#475569"};

// Horizontal bar chart as SVG.
std::string barChart(const std::vector<std::pair<std::string, double>>& rows, const std::string& unit) {
    if (rows.empty()) return "<p class='muted'>no data</p>";
    double max = 0;
    for (const auto& r : rows) max = std::max(max, r.second);
    const int row_h = 22, label_w = 220, width = 720;
    std::ostringstream s;
    s << "<svg viewBox='0 0 " << width << " " << rows.size() * row_h + 4 << "' class='chart'>";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const double w = max > 0 ? (width - label_w - 90) * rows[i].second / max : 0;
        const int y = static_cast<int>(i) * row_h;
        s << "<text x='" << label_w - 6 << "' y='" << y + 15 << "' text-anchor='end' class='lbl'>" << h(rows[i].first) << "</text>";
        s << "<rect x='" << label_w << "' y='" << y + 3 << "' width='" << fmt(w, 1) << "' height='" << row_h - 7 << "' fill='" << kPalette[i % 10] << "' rx='3'/>";
        s << "<text x='" << fmt(label_w + w + 6, 1) << "' y='" << y + 15 << "' class='val'>" << fmt(rows[i].second, rows[i].second < 100 ? 1 : 0) << " " << unit << "</text>";
    }
    s << "</svg>";
    return s.str();
}

// Line/area chart of the timeline as SVG.
std::string timelineChart(const std::vector<TimeBucket>& timeline, double bucket_seconds) {
    if (timeline.empty()) return "<p class='muted'>no data</p>";
    const int width = 760, height = 200, pad_l = 50, pad_b = 24;
    uint64_t max_pkts = 1;
    for (const auto& b : timeline) max_pkts = std::max(max_pkts, b.packets);
    const std::size_t n = timeline.size();
    const std::size_t step = std::max<std::size_t>(1, n / 760);  // downsample for very long captures
    std::ostringstream s;
    s << "<svg viewBox='0 0 " << width << " " << height << "' class='chart'>";
    auto path = [&](auto value, const char* color, const char* fill) {
        std::ostringstream p;
        bool first = true;
        for (std::size_t i = 0; i < n; i += step) {
            uint64_t v = 0;
            for (std::size_t j = i; j < std::min(n, i + step); ++j) v = std::max(v, value(timeline[j]));
            const double x = n == 1 ? pad_l + (width - pad_l - 10) / 2.0 : pad_l + (width - pad_l - 10) * static_cast<double>(i) / static_cast<double>(n - 1);
            const double y = (height - pad_b) - (height - pad_b - 10) * static_cast<double>(v) / static_cast<double>(max_pkts);
            p << (first ? "M" : "L") << fmt(x, 1) << " " << fmt(y, 1) << " ";
            first = false;
        }
        if (n == 1) s << "<circle cx='" << fmt(pad_l + (width - pad_l - 10) / 2.0, 1) << "' cy='" << fmt((height - pad_b) - (height - pad_b - 10) * static_cast<double>(value(timeline[0])) / static_cast<double>(max_pkts), 1) << "' r='4' fill='" << color << "'/>";
        else s << "<path d='" << p.str() << "' fill='none' stroke='" << color << "' stroke-width='1.5'/>";
        (void)fill;
    };
    s << "<line x1='" << pad_l << "' y1='" << height - pad_b << "' x2='" << width - 10 << "' y2='" << height - pad_b << "' stroke='#94a3b8'/>";
    s << "<line x1='" << pad_l << "' y1='10' x2='" << pad_l << "' y2='" << height - pad_b << "' stroke='#94a3b8'/>";
    s << "<text x='" << pad_l - 4 << "' y='14' text-anchor='end' class='lbl'>" << max_pkts << "</text>";
    s << "<text x='" << pad_l - 4 << "' y='" << height - pad_b << "' text-anchor='end' class='lbl'>0</text>";
    s << "<text x='" << (width + pad_l) / 2 << "' y='" << height - 6 << "' text-anchor='middle' class='lbl'>time since first packet (" << fmt(static_cast<double>(n) * bucket_seconds, 1) << " s, " << fmt(bucket_seconds * 1000, 0) << " ms buckets)</text>";
    path([](const TimeBucket& b) { return b.packets; }, "#2563eb", nullptr);
    path([](const TimeBucket& b) { return b.excluded_packets; }, "#dc2626", nullptr);
    s << "<text x='" << width - 220 << "' y='14' class='lbl'><tspan fill='#2563eb'>packets/bucket</tspan>  <tspan fill='#dc2626'>excluded/bucket</tspan></text>";
    s << "</svg>";
    return s.str();
}

}  // namespace

std::string renderHtmlReport(const AnalysisResult& r, const ReportOptions& options) {
    const CaptureStatistics& s = r.stats;
    std::ostringstream o;
    o << "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>" << h(options.title) << "</title>"
      << "<style>body{font-family:Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:#f8fafc;color:#0f172a}"
         "header{background:#0f172a;color:#fff;padding:20px 32px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:#cbd5e1;font-size:13px}"
         "main{padding:24px 32px;max-width:1200px;margin:auto}section{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 22px;margin-bottom:20px}"
         "h2{font-size:17px;margin:0 0 12px;color:#1e293b}table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid #e2e8f0;text-align:left}"
         "th{background:#f1f5f9;font-weight:600}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}"
         ".card{background:#f1f5f9;border-radius:8px;padding:12px}.card .k{font-size:12px;color:#64748b}.card .v{font-size:20px;font-weight:600;margin-top:2px}"
         ".chart{width:100%;height:auto}.lbl{font-size:11px;fill:#334155}.val{font-size:11px;fill:#0f172a}.muted{color:#64748b}.notice{background:#fef3c7;border:1px solid #f59e0b;padding:10px 14px;border-radius:8px;font-size:13px}"
         ".tag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px}.tag.c{background:#dcfce7;color:#166534}.tag.i{background:#fef9c3;color:#854d0e}.tag.u{background:#e2e8f0;color:#334155}"
         "footer{text-align:center;color:#64748b;font-size:12px;padding:16px}</style></head><body>";
    o << "<header><h1>" << h(options.title) << "</h1><p>Generated by " << APA_PRODUCT_NAME << " " << APA_VERSION_STRING << " &middot; "
      << captureFormatName(r.file_info.format) << " &middot; " << linkTypeName(r.file_info.link_type) << " &middot; " << formatBytes(r.file_info.file_size) << "</p></header><main>";
    if (options.privacy_notice)
        o << "<div class='notice'>Privacy notice: this report contains IP addresses, host names and other network metadata extracted from the capture. Share it only with authorised recipients.</div><br>";

    // Summary cards
    o << "<section><h2>Capture summary</h2><div class='cards'>";
    auto card = [&](const std::string& k, const std::string& v) { o << "<div class='card'><div class='k'>" << h(k) << "</div><div class='v'>" << h(v) << "</div></div>"; };
    card("Packets", std::to_string(s.packets));
    card("Traffic", formatBytes(s.bytes));
    card("Duration", formatDuration(s.durationSeconds()));
    card("Packets / s", fmt(s.packetsPerSecond(), 1));
    card("Throughput", formatRate(s.bytesPerSecond()));
    card("Flows", std::to_string(s.flows_created));
    card("Unique addresses", std::to_string(s.uniqueAddresses()));
    card("Applications", std::to_string(s.applications.count("") ? s.applications.size() - 1 : s.applications.size()));
    card("Retained / excluded", std::to_string(s.retained_packets) + " / " + std::to_string(s.excluded_packets));
    card("Retransmissions", std::to_string(s.retransmissions));
    o << "</div>";
    if (s.packets) o << "<p class='muted'>Capture time (UTC): " << h(s.first_timestamp.toIsoString()) << " to " << h(s.last_timestamp.toIsoString()) << ". Processed in " << fmt(r.elapsed_seconds, 3) << " s using " << r.threads_used << " worker thread(s)" << (r.two_pass ? ", two-pass filtering" : "") << ".</p>";
    o << "</section>";

    o << "<section><h2>Traffic over time</h2>" << timelineChart(s.timeline, s.timeline_bucket_seconds) << "</section>";

    // Protocols
    o << "<section><h2>Protocol distribution</h2>";
    std::vector<std::pair<std::string, double>> rows;
    std::vector<std::pair<Protocol, Counter>> prot(s.app_protocols.begin(), s.app_protocols.end());
    std::sort(prot.begin(), prot.end(), [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
    for (std::size_t i = 0; i < prot.size() && i < options.top_n; ++i) rows.emplace_back(protocolName(prot[i].first), static_cast<double>(prot[i].second.packets));
    o << barChart(rows, "packets");
    o << "<table><tr><th>Layer</th><th>Protocol</th><th class='num'>Packets</th><th class='num'>Bytes</th><th class='num'>Share</th></tr>";
    auto protoRows = [&](const char* layer, const std::map<Protocol, Counter>& m) {
        for (const auto& [p, c] : m)
            o << "<tr><td>" << layer << "</td><td>" << protocolName(p) << "</td><td class='num'>" << c.packets << "</td><td class='num'>" << formatBytes(c.bytes) << "</td><td class='num'>" << fmt(s.packets ? 100.0 * static_cast<double>(c.packets) / static_cast<double>(s.packets) : 0.0) << "%</td></tr>";
    };
    protoRows("Link", s.link_protocols);
    protoRows("Network", s.network_protocols);
    protoRows("Transport", s.transport_protocols);
    protoRows("Application", s.app_protocols);
    o << "</table></section>";

    // Applications
    o << "<section><h2>Applications</h2>";
    rows.clear();
    auto apps = sortedApplications(s);
    for (std::size_t i = 0; i < apps.size() && i < options.top_n; ++i) rows.emplace_back(apps[i]->name.empty() ? "unknown" : apps[i]->name, static_cast<double>(apps[i]->bytes) / 1024.0);
    o << barChart(rows, "KiB");
    o << "<table><tr><th>Application</th><th>Category</th><th class='num'>Packets</th><th class='num'>Bytes</th><th class='num'>Upload</th><th class='num'>Download</th><th class='num'>Flows</th><th>Confidence</th></tr>";
    for (const ApplicationStats* a : apps)
        o << "<tr><td>" << h(a->name.empty() ? "unknown" : a->name) << "</td><td>" << h(a->category) << "</td><td class='num'>" << a->packets << "</td><td class='num'>" << formatBytes(a->bytes) << "</td><td class='num'>" << formatBytes(a->upload_bytes) << "</td><td class='num'>" << formatBytes(a->download_bytes) << "</td><td class='num'>" << a->flows << "</td><td>" << a->confirmed_flows << " confirmed, " << a->inferred_flows << " inferred</td></tr>";
    o << "</table></section>";

    // Endpoints
    o << "<section><h2>Top endpoints</h2><div style='display:grid;grid-template-columns:1fr 1fr;gap:16px'>";
    o << "<div><h3>Top sources (bytes sent)</h3><table><tr><th>Address</th><th class='num'>Packets</th><th class='num'>Bytes</th></tr>";
    for (const auto& [ip, e] : topEndpoints(s, true, options.top_n)) o << "<tr><td>" << h(ip.toString()) << "</td><td class='num'>" << e.packets_sent << "</td><td class='num'>" << formatBytes(e.bytes_sent) << "</td></tr>";
    o << "</table></div><div><h3>Top destinations (bytes received)</h3><table><tr><th>Address</th><th class='num'>Packets</th><th class='num'>Bytes</th></tr>";
    for (const auto& [ip, e] : topEndpoints(s, false, options.top_n)) o << "<tr><td>" << h(ip.toString()) << "</td><td class='num'>" << e.packets_received << "</td><td class='num'>" << formatBytes(e.bytes_received) << "</td></tr>";
    o << "</table></div></div></section>";

    // Sizes
    o << "<section><h2>Packet size distribution</h2>";
    rows.clear();
    for (std::size_t i = 0; i < s.size_histogram.size(); ++i) rows.emplace_back(CaptureStatistics::sizeBucketLabel(i), static_cast<double>(s.size_histogram[i]));
    o << barChart(rows, "packets") << "</section>";

    // Filtering
    o << "<section><h2>Filtering results</h2>";
    if (r.filter_stats.per_rule.empty()) {
        o << "<p class='muted'>No filtering rules were applied.</p>";
    } else {
        rows.clear();
        rows.emplace_back("retained", static_cast<double>(s.retained_packets));
        rows.emplace_back("excluded", static_cast<double>(s.excluded_packets));
        o << barChart(rows, "packets");
        o << "<table><tr><th>Rule</th><th>Name</th><th>Action</th><th class='num'>Packets</th><th class='num'>Bytes</th></tr>";
        for (const auto& rs : r.filter_stats.per_rule)
            o << "<tr><td>" << h(rs.rule_id) << "</td><td>" << h(rs.rule_name) << "</td><td>" << ruleActionName(rs.action) << "</td><td class='num'>" << rs.packets << "</td><td class='num'>" << formatBytes(rs.bytes) << "</td></tr>";
        o << "<tr><td colspan='3'>(default action)</td><td class='num'>" << r.filter_stats.default_action_hits << "</td><td></td></tr></table>";
        if (!r.output_path.empty()) o << "<p>Filtered capture written to <code>" << h(r.output_path) << "</code> (" << r.output_packets << " packets, " << (r.two_pass ? "two-pass: complete connections" : "streaming decisions") << "). The original capture was not modified.</p>";
    }
    o << "</section>";

    // Flows
    if (options.include_flows && !r.flows.empty()) {
        o << "<section><h2>Network flows (" << r.flows.size() << ")</h2><table><tr><th>#</th><th>Initiator</th><th>Responder</th><th>Protocol</th><th>Application</th><th class='num'>Packets</th><th class='num'>Bytes</th><th class='num'>Duration</th><th>State</th><th>Name</th></tr>";
        std::size_t n = 0;
        for (const auto& f : r.flows) {
            if (n++ >= 2000) { o << "<tr><td colspan='10' class='muted'>... " << (r.flows.size() - 2000) << " more flows (see CSV/JSON export)</td></tr>"; break; }
            const char* cls = f.classification.confidence == Confidence::Confirmed ? "c" : (f.classification.confidence == Confidence::Inferred ? "i" : "u");
            o << "<tr><td>" << f.id << "</td><td>" << h(f.initiator.toString()) << ":" << f.initiator_port << "</td><td>" << h(f.responder.toString()) << ":" << f.responder_port << "</td><td>" << protocolName(f.app_protocol != Protocol::Unknown ? f.app_protocol : f.transport)
              << "</td><td>" << (f.classification.known() ? "<span class='tag " + std::string(cls) + "'>" + h(f.classification.application) + "</span>" : "<span class='tag u'>unknown</span>")
              << "</td><td class='num'>" << f.packets() << "</td><td class='num'>" << formatBytes(f.bytes()) << "</td><td class='num'>" << formatDuration(f.durationSeconds()) << "</td><td>" << (f.transport == Protocol::Tcp ? tcpConnStateName(f.tcp_state) : (f.active ? "open" : "done")) << "</td><td>" << h(!f.server_name.empty() ? f.server_name : f.dns_query) << "</td></tr>";
        }
        o << "</table></section>";
    }

    // Warnings and limitations
    o << "<section><h2>Parsing warnings and limitations</h2>";
    if (s.warning_counts.empty() && r.warnings.empty()) o << "<p class='muted'>No parser warnings.</p>";
    else {
        o << "<table><tr><th>Warning</th><th class='num'>Packets</th></tr>";
        for (const auto& [name, c] : s.warning_counts) o << "<tr><td>" << h(name) << "</td><td class='num'>" << c.packets << "</td></tr>";
        o << "</table><ul>";
        for (const auto& w : r.warnings) o << "<li>" << h(w) << "</li>";
        o << "</ul>";
    }
    o << "<ul class='muted'><li>Application names come from observable metadata (TLS SNI, HTTP Host, DNS names); encrypted payloads are never decrypted.</li>"
         "<li>Flows with Encrypted Client Hello, encrypted DNS, VPN tunnels or QUIC without a resolvable name can only be inferred or remain unknown.</li>"
         "<li>Port-based evidence yields inferred results; IP addresses alone never classify a flow.</li></ul></section>";
    o << "</main><footer>" << APA_PRODUCT_NAME << " " << APA_VERSION_STRING << " &middot; all processing was performed locally; nothing was uploaded.</footer></body></html>\n";
    return o.str();
}

}  // namespace apa
