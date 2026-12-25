// SPDX-License-Identifier: MIT
// packet_analyzer - command-line interface.
//
// Sub-commands:  analyze | filter | stats | apps | flows | packets | report | interfaces | capture | rules | version | help
// Legacy forms:  packet_analyzer <in.pcap> <out.pcap> [--block-app X] [--block-ip IP] [--block-domain D] [--lbs N] [--fps N]
//                packet_analyzer <in.pcap> [max_packets]
#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "apa/capture/live_capture.hpp"
#include "apa/core/file_util.hpp"
#include "apa/core/logger.hpp"
#include "apa/core/sanitize.hpp"
#include "apa/core/version.hpp"
#include "apa/engine/analysis_session.hpp"
#include "apa/reporting/report.hpp"

using namespace apa;

namespace {

enum ExitCode : int {
    kOk = 0,
    kError = 1,
    kUsage = 2,
    kInputError = 3,
    kOutputError = 4,
    kConfigError = 5,
    kCancelled = 6,
};

std::atomic<bool> g_interrupted{false};
AnalysisSession* g_session = nullptr;
LiveCapture* g_capture = nullptr;

void onSignal(int) {
    g_interrupted.store(true);
    if (g_session) g_session->cancel();
    if (g_capture) g_capture->stop();
}

void printUsage() {
    std::cout <<
        "Advanced Packet Analyzer " APA_VERSION_STRING " - offline/live packet analysis with deep packet inspection\n"
        "\n"
        "Usage:\n"
        "  packet_analyzer analyze <capture> [options]        Full analysis: summary, protocols, applications\n"
        "  packet_analyzer filter <capture> <out.pcap> [opts] Apply rules and write a filtered PCAP (original untouched)\n"
        "  packet_analyzer stats <capture> [options]          Protocol statistics\n"
        "  packet_analyzer apps <capture> [options]           Application statistics\n"
        "  packet_analyzer flows <capture> [options]          Network flow table\n"
        "  packet_analyzer packets <capture> [options]        Packet list (use --count N to limit)\n"
        "  packet_analyzer report <capture> [options]         Write JSON/CSV/HTML reports (--json/--csv/--html)\n"
        "  packet_analyzer rules check <rules.json>           Validate a rules file\n"
        "  packet_analyzer interfaces                         List capture interfaces (requires Npcap/libpcap)\n"
        "  packet_analyzer capture <interface> -o <file> [--duration S] [--count N] [--bpf \"expr\"]\n"
        "  packet_analyzer version | help\n"
        "\n"
        "Common options:\n"
        "  -r, --rules <file.json>        Filtering rules (JSON)\n"
        "  -o, --output <file.pcap>       Write retained packets to this file (never overwrites unless --overwrite)\n"
        "      --overwrite                Allow replacing existing output/report files\n"
        "  -t, --threads <N>              Worker threads (1 = single-threaded, default: automatic)\n"
        "  -n, --max-packets <N>          Stop after N packets\n"
        "  -s, --signatures <file.json>   Application signature database (default: config/app_signatures.json)\n"
        "      --streaming                Decide rules per packet as they arrive (default: two-pass when rules use flows)\n"
        "      --two-pass                 Force two-pass filtering (complete connections excluded)\n"
        "      --no-checksums             Skip IPv4/TCP/UDP checksum validation\n"
        "      --block-app <name>         Shortcut: deny application (repeatable)\n"
        "      --block-ip <ip|cidr>       Shortcut: deny source address (repeatable)\n"
        "      --block-domain <domain>    Shortcut: deny domain and sub-domains (repeatable)\n"
        "      --block-port <port>        Shortcut: deny port (repeatable)\n"
        "      --block-protocol <name>    Shortcut: deny protocol (repeatable)\n"
        "      --json <file>  --csv <base>  --html <file>   Reports (report/analyze commands)\n"
        "      --count <N>                Rows to print for packets/flows (default 50, 0 = all)\n"
        "  -q, --quiet                    Only errors\n"
        "  -v, --verbose                  Debug logging\n"
        "\n"
        "Exit codes: 0 ok, 1 error, 2 usage, 3 input file, 4 output file, 5 configuration, 6 cancelled\n"
        "Legacy syntax (kept for compatibility): packet_analyzer <in.pcap> <out.pcap> --block-app YouTube --block-ip 192.168.1.50\n";
}

struct CliOptions {
    std::string command;
    std::vector<std::string> positional;
    std::string rules_path;
    std::string output_path;
    std::string signatures_path;
    std::string json_path, csv_path, html_path;
    bool overwrite = false;
    unsigned threads = 0;
    uint64_t max_packets = 0;
    FilterMode filter_mode = FilterMode::Auto;
    bool checksums = true;
    bool quiet = false;
    bool verbose = false;
    std::size_t count = 50;
    std::vector<std::string> block_apps, block_ips, block_domains, block_ports, block_protocols;
    // live capture
    double duration_s = 0;
    uint64_t packet_limit = 0;
    std::string bpf;
    int lbs = 0, fps = 0;  // legacy
};

bool parseUnsigned(const std::string& s, uint64_t& out) {
    if (s.empty() || s.size() > 18) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    out = v;
    return true;
}

int parseArgs(int argc, char** argv, CliOptions& o) {
    std::vector<std::string> args(argv + 1, argv + argc);
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto needValue = [&](std::string& out) -> bool {
            if (i + 1 >= args.size()) { std::cerr << "error: option " << a << " requires a value\n"; return false; }
            out = args[++i];
            return true;
        };
        std::string v;
        if (a == "-h" || a == "--help") { o.command = "help"; return kOk; }
        else if (a == "-r" || a == "--rules") { if (!needValue(o.rules_path)) return kUsage; }
        else if (a == "-o" || a == "--output") { if (!needValue(o.output_path)) return kUsage; }
        else if (a == "-s" || a == "--signatures") { if (!needValue(o.signatures_path)) return kUsage; }
        else if (a == "--json") { if (!needValue(o.json_path)) return kUsage; }
        else if (a == "--csv") { if (!needValue(o.csv_path)) return kUsage; }
        else if (a == "--html") { if (!needValue(o.html_path)) return kUsage; }
        else if (a == "--overwrite") o.overwrite = true;
        else if (a == "--streaming") o.filter_mode = FilterMode::Streaming;
        else if (a == "--two-pass") o.filter_mode = FilterMode::TwoPass;
        else if (a == "--no-checksums") o.checksums = false;
        else if (a == "-q" || a == "--quiet") o.quiet = true;
        else if (a == "-v" || a == "--verbose") o.verbose = true;
        else if (a == "-t" || a == "--threads") {
            uint64_t n;
            if (!needValue(v) || !parseUnsigned(v, n) || n < 1 || n > 64) { std::cerr << "error: --threads expects a number between 1 and 64\n"; return kUsage; }
            o.threads = static_cast<unsigned>(n);
        } else if (a == "-n" || a == "--max-packets") {
            if (!needValue(v) || !parseUnsigned(v, o.max_packets)) { std::cerr << "error: --max-packets expects a non-negative integer\n"; return kUsage; }
        } else if (a == "--count") {
            uint64_t n;
            if (!needValue(v) || !parseUnsigned(v, n)) { std::cerr << "error: --count expects a non-negative integer\n"; return kUsage; }
            o.count = static_cast<std::size_t>(n);
        } else if (a == "--duration") {
            if (!needValue(v)) return kUsage;
            try { o.duration_s = std::stod(v); } catch (...) { std::cerr << "error: --duration expects seconds\n"; return kUsage; }
            if (o.duration_s < 0) { std::cerr << "error: --duration must be >= 0\n"; return kUsage; }
        } else if (a == "--bpf" || a == "--filter") { if (!needValue(o.bpf)) return kUsage; }
        else if (a == "--block-app") { if (!needValue(v)) return kUsage; o.block_apps.push_back(v); }
        else if (a == "--block-ip") { if (!needValue(v)) return kUsage; o.block_ips.push_back(v); }
        else if (a == "--block-domain") { if (!needValue(v)) return kUsage; o.block_domains.push_back(v); }
        else if (a == "--block-port") { if (!needValue(v)) return kUsage; o.block_ports.push_back(v); }
        else if (a == "--block-protocol") { if (!needValue(v)) return kUsage; o.block_protocols.push_back(v); }
        else if (a == "--lbs" || a == "--fps") {
            uint64_t n;
            if (!needValue(v) || !parseUnsigned(v, n) || n < 1 || n > 64) { std::cerr << "error: " << a << " expects a number between 1 and 64 (legacy thread option)\n"; return kUsage; }
            (a == "--lbs" ? o.lbs : o.fps) = static_cast<int>(n);
        } else if (!a.empty() && a[0] == '-' && a != "-") {
            std::cerr << "error: unknown option " << a << "\n";
            return kUsage;
        } else {
            o.positional.push_back(a);
        }
    }
    // Legacy thread option: lbs x fps worker threads.
    if (o.lbs || o.fps) {
        const int total = (o.lbs ? o.lbs : 1) * (o.fps ? o.fps : 1);
        if (o.threads == 0) o.threads = static_cast<unsigned>(std::min(total, 64));
    }
    static const char* commands[] = {"analyze", "filter", "stats", "apps", "flows", "packets", "report", "rules", "interfaces", "capture", "version", "help"};
    if (!o.positional.empty()) {
        for (const char* c : commands) {
            if (o.positional.front() == c) { o.command = c; o.positional.erase(o.positional.begin()); break; }
        }
    }
    if (o.command.empty()) {
        // Legacy forms
        if (o.positional.size() >= 2 && (toLowerAscii(o.positional[1]).find(".pcap") != std::string::npos)) {
            o.command = "filter";
        } else if (o.positional.size() == 2) {
            uint64_t n;
            if (parseUnsigned(o.positional[1], n)) { o.command = "packets"; o.count = static_cast<std::size_t>(n); o.positional.pop_back(); }
            else o.command = "filter";
        } else if (o.positional.size() == 1) {
            o.command = "analyze";
        } else {
            o.command = "help";
        }
    }
    return kOk;
}

int statusExit(const Error& e) {
    switch (e.code) {
        case ErrorCode::FileNotFound:
        case ErrorCode::FileOpenFailed:
        case ErrorCode::InvalidFormat:
        case ErrorCode::Truncated:
        case ErrorCode::Corrupt: return kInputError;
        case ErrorCode::OutputExists:
        case ErrorCode::IoError: return kOutputError;
        case ErrorCode::InvalidConfig:
        case ErrorCode::InvalidArgument: return kConfigError;
        case ErrorCode::Cancelled: return kCancelled;
        default: return kError;
    }
}

std::shared_ptr<SignatureDatabase> loadSignatures(const CliOptions& o, bool quiet) {
    auto db = std::make_shared<SignatureDatabase>();
    std::string path = o.signatures_path;
    if (path.empty()) path = SignatureDatabase::locateDefaultFile(executableDirectory());
    if (path.empty()) {
        if (!quiet) std::cerr << "warning: app_signatures.json not found - applications will be reported as unknown (use --signatures)\n";
        return db;
    }
    Status st = db->loadFromFile(path);
    if (!st.ok()) {
        std::cerr << "error: " << st.toString() << "\n";
        return nullptr;
    }
    return db;
}

bool buildRules(const CliOptions& o, RuleSet& rules) {
    if (!o.rules_path.empty()) {
        Status st = rules.loadFromFile(o.rules_path);
        if (!st.ok()) { std::cerr << "error: " << st.toString() << "\n"; return false; }
    }
    for (const auto& a : o.block_apps) rules.addDenyApplication(a);
    for (const auto& ip : o.block_ips) {
        if (!CidrRange::parse(ip)) { std::cerr << "error: --block-ip: invalid address or CIDR \"" << sanitizeForDisplay(ip) << "\"\n"; return false; }
        rules.addDenyIp(ip, true);
    }
    for (const auto& d : o.block_domains) {
        std::string check = d.rfind("*.", 0) == 0 ? d.substr(2) : d;
        if (!isPlausibleHostname(check)) { std::cerr << "error: --block-domain: invalid domain \"" << sanitizeForDisplay(d) << "\"\n"; return false; }
        rules.addDenyDomain(d);
    }
    for (const auto& p : o.block_ports) {
        uint64_t n;
        if (!parseUnsigned(p, n) || n > 65535) { std::cerr << "error: --block-port: invalid port \"" << sanitizeForDisplay(p) << "\"\n"; return false; }
        rules.addDenyPort(static_cast<uint16_t>(n));
    }
    for (const auto& p : o.block_protocols) {
        const Protocol proto = protocolFromName(p);
        if (proto == Protocol::Unknown) { std::cerr << "error: --block-protocol: unknown protocol \"" << sanitizeForDisplay(p) << "\"\n"; return false; }
        rules.addDenyProtocol(proto);
    }
    if (Status st = rules.validate(); !st.ok()) { std::cerr << "error: " << st.toString() << "\n"; return false; }
    return true;
}

int writeReports(const CliOptions& o, const AnalysisResult& result) {
    ReportOptions ro;
    ro.title = "Analysis of " + baseName(o.positional.empty() ? std::string("capture") : o.positional.front());
    int rc = kOk;
    auto save = [&](const std::string& path, const std::string& content, const char* kind) {
        Status st = writeReportFile(path, content, o.overwrite);
        if (!st.ok()) { std::cerr << "error: " << st.toString() << "\n"; rc = kOutputError; return; }
        if (!o.quiet) std::cout << kind << " report written to: " << path << "\n";
    };
    if (!o.json_path.empty()) save(o.json_path, renderJsonReport(result, ro), "JSON");
    if (!o.html_path.empty()) save(o.html_path, renderHtmlReport(result, ro), "HTML");
    if (!o.csv_path.empty()) {
        auto files = writeCsvReportSet(result, o.csv_path, o.overwrite, 0);
        if (!files) { std::cerr << "error: " << files.error().toString() << "\n"; rc = kOutputError; }
        else if (!o.quiet) for (const auto& f : files.value()) std::cout << "CSV written to: " << f << "\n";
    }
    if ((!o.json_path.empty() || !o.html_path.empty() || !o.csv_path.empty()) && !o.quiet)
        std::cout << "Note: reports contain IP addresses and host names from the capture - treat them as sensitive.\n";
    return rc;
}

int runAnalysis(const CliOptions& o) {
    if (o.positional.empty()) { std::cerr << "error: no capture file given\n"; return kUsage; }
    const std::string input = o.positional.front();
    AnalysisOptions ao;
    ao.input_path = input;
    ao.overwrite_output = o.overwrite;
    ao.threads = o.threads;
    ao.max_packets = o.max_packets;
    ao.filter_mode = o.filter_mode;
    ao.validate_checksums = o.checksums;
    if (o.command == "filter") {
        if (o.positional.size() < 2 && o.output_path.empty()) { std::cerr << "error: filter needs an output file (second argument or --output)\n"; return kUsage; }
        ao.output_path = o.output_path.empty() ? o.positional[1] : o.output_path;
    } else {
        ao.output_path = o.output_path;
    }
    if (!ao.output_path.empty() && ao.output_path == input) { std::cerr << "error: output file must differ from the input file\n"; return kOutputError; }
    if (!buildRules(o, ao.rules)) return kConfigError;
    ao.signatures = loadSignatures(o, o.quiet);
    if (!ao.signatures) return kConfigError;
    ao.keep_packet_index = (o.command == "packets" || !o.csv_path.empty() || !o.json_path.empty() || o.command == "analyze");
    if (o.command == "stats" || o.command == "apps" || o.command == "flows" || o.command == "filter") ao.keep_packet_index = false;

    AnalysisSession session(ao);
    g_session = &session;
    if (!o.quiet) {
        session.setProgressCallback([](const ProgressInfo& p) {
            if (p.total_bytes) {
                const double pct = 100.0 * static_cast<double>(p.bytes_consumed) / static_cast<double>(p.total_bytes);
                std::fprintf(stderr, "\r[pass %d/%d] %5.1f%%  %llu packets  %llu flows  %.1fs   ", p.pass, p.passes, pct, static_cast<unsigned long long>(p.packets), static_cast<unsigned long long>(p.flows_active), p.elapsed_seconds);
            } else {
                std::fprintf(stderr, "\r%llu packets  %.1fs   ", static_cast<unsigned long long>(p.packets), p.elapsed_seconds);
            }
            std::fflush(stderr);
        }, 250);
    }
    auto result = session.run();
    g_session = nullptr;
    if (!o.quiet) std::fprintf(stderr, "\r%60s\r", "");
    if (!result) { std::cerr << "error: " << result.error().toString() << "\n"; return statusExit(result.error()); }
    const AnalysisResult& r = result.value();

    {
        if (o.command == "analyze" || o.command == "filter" || o.command == "report") std::cout << renderTextSummary(r);
        if (o.command == "analyze" || o.command == "stats") std::cout << renderTextProtocols(r);
        if (o.command == "analyze" || o.command == "apps") std::cout << renderTextApplications(r);
        if (o.command == "flows") std::cout << renderTextFlows(r, o.count);
        if (o.command == "packets") std::cout << renderTextPackets(r, o.count);
        if (o.command == "analyze" || o.command == "filter") std::cout << renderTextFilterStats(r);
        if (o.command == "analyze" && !r.flows.empty()) std::cout << renderTextFlows(r, std::min<std::size_t>(o.count, 25));
    }
    int rc = writeReports(o, r);
    if (r.cancelled) return kCancelled;
    if (r.input_corrupt) { std::cerr << "warning: " << r.input_message << "\n"; }
    return rc;
}

int runInterfaces() {
    auto lib = PcapLibrary::load();
    if (!lib) {
        std::cout << "Live capture library not available: " << lib.error().message << "\n"
                  << "Offline analysis is unaffected. Install Npcap (Windows) or libpcap (Linux/macOS) to enable live capture.\n";
        return kError;
    }
    auto ifaces = lib.value()->listInterfaces();
    if (!ifaces) { std::cerr << "error: " << ifaces.error().toString() << "\n"; return kError; }
    std::cout << "Capture library: " << lib.value()->version() << "\n";
    if (ifaces.value().empty()) std::cout << "No capture interfaces found (administrator rights may be required).\n";
    for (std::size_t i = 0; i < ifaces.value().size(); ++i) {
        const auto& d = ifaces.value()[i];
        std::cout << "  [" << i << "] " << d.name << "\n";
        if (!d.description.empty()) std::cout << "        " << d.description << "\n";
        for (const auto& a : d.addresses) std::cout << "        " << a << "\n";
        if (d.loopback) std::cout << "        (loopback)\n";
        if (!d.up) std::cout << "        (down)\n";
    }
    return kOk;
}

int runCapture(const CliOptions& o) {
    if (o.positional.empty()) { std::cerr << "error: capture needs an interface name or index (see 'interfaces')\n"; return kUsage; }
    if (o.output_path.empty()) { std::cerr << "error: capture needs --output <file.pcap>\n"; return kUsage; }
    auto lib = PcapLibrary::load();
    if (!lib) { std::cerr << "error: " << lib.error().message << "\n"; return kError; }
    LiveCaptureOptions co;
    co.interface_name = o.positional.front();
    co.output_path = o.output_path;
    co.overwrite_output = o.overwrite;
    co.bpf_filter = o.bpf;
    co.duration_seconds = o.duration_s;
    co.packet_limit = o.max_packets;
    co.promiscuous = false;
    // Resolve numeric index
    uint64_t idx;
    if (parseUnsigned(co.interface_name, idx)) {
        auto ifaces = lib.value()->listInterfaces();
        if (ifaces && idx < ifaces.value().size()) co.interface_name = ifaces.value()[idx].name;
    }
    LiveCapture capture(lib.value(), co);
    g_capture = &capture;
    if (!o.quiet) std::cout << "Capturing on " << co.interface_name << " -> " << co.output_path << " (Ctrl+C to stop)\n"
                            << "Only capture traffic on networks you are authorised to monitor.\n";
    Status st = capture.start();
    if (!st.ok()) { std::cerr << "error: " << st.toString() << "\n"; g_capture = nullptr; return kError; }
    capture.wait();
    g_capture = nullptr;
    const auto stats = capture.statistics();
    if (!o.quiet) std::cout << "\nCaptured " << stats.packets << " packets (" << formatBytes(stats.bytes) << "), " << stats.dropped << " dropped by the driver, " << formatDuration(stats.elapsed_seconds) << "\n";
    if (!capture.lastError().empty()) { std::cerr << "error: " << capture.lastError() << "\n"; return kError; }
    return g_interrupted.load() ? kCancelled : kOk;
}

int runRules(const CliOptions& o) {
    if (o.positional.size() < 2 || o.positional[0] != "check") { std::cerr << "usage: packet_analyzer rules check <rules.json>\n"; return kUsage; }
    RuleSet rules;
    Status st = rules.loadFromFile(o.positional[1]);
    if (!st.ok()) { std::cerr << "INVALID: " << st.toString() << "\n"; return kConfigError; }
    std::cout << "OK: " << rules.rules.size() << " rules, default action " << ruleActionName(rules.default_action) << "\n";
    for (const Rule* r : rules.ordered())
        std::cout << "  [" << r->priority << "] " << r->id << (r->enabled ? "" : " (disabled)") << ": " << ruleActionName(r->action) << " if " << r->describeMatch() << "\n";
    return kOk;
}

}  // namespace

int main(int argc, char** argv) {
    CliOptions o;
    const int parse_rc = parseArgs(argc, argv, o);
    if (parse_rc != kOk) { printUsage(); return parse_rc; }
    Logger::instance().setLevel(o.verbose ? LogLevel::Debug : (o.quiet ? LogLevel::Error : LogLevel::Warning));
    std::signal(SIGINT, onSignal);
#ifdef SIGTERM
    std::signal(SIGTERM, onSignal);
#endif
    if (o.command == "help") { printUsage(); return kOk; }
    if (o.command == "version") { std::cout << APA_PRODUCT_NAME << " " << APA_VERSION_STRING << "\n"; return kOk; }
    if (o.command == "interfaces") return runInterfaces();
    if (o.command == "capture") return runCapture(o);
    if (o.command == "rules") return runRules(o);
    return runAnalysis(o);
}
