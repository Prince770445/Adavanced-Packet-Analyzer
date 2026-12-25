// SPDX-License-Identifier: MIT
// Throughput benchmark: runs the analysis pipeline on a capture with different
// worker-thread counts and prints measured numbers (no estimates).
//
//   apa_bench <capture.pcap> [--threads 1,2,4,8] [--repeat 3] [--rules rules.json] [--output-dir DIR] [--csv results.csv]
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "apa/core/file_util.hpp"
#include "apa/core/timestamp.hpp"
#include "apa/engine/analysis_session.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <psapi.h>
#elif defined(__linux__)
#include <sys/resource.h>
#endif

using namespace apa;

namespace {

double peakRssMiB() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc)) return static_cast<double>(pmc.PeakWorkingSetSize) / (1024.0 * 1024.0);
    return 0;
#elif defined(__linux__)
    rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    return static_cast<double>(ru.ru_maxrss) / 1024.0;
#else
    return 0;
#endif
}

std::vector<unsigned> parseThreads(const std::string& s) {
    std::vector<unsigned> out;
    std::size_t pos = 0;
    while (pos < s.size()) {
        std::size_t comma = s.find(',', pos);
        out.push_back(static_cast<unsigned>(std::atoi(s.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos).c_str())));
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: apa_bench <capture> [--threads 1,2,4,8] [--repeat 3] [--rules file] [--output-dir DIR] [--csv file]\n");
        return 2;
    }
    std::string input = argv[1];
    std::vector<unsigned> threads = {1, 2, 4, 8};
    int repeat = 3;
    std::string rules_path, output_dir, csv_path;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--threads" && i + 1 < argc) threads = parseThreads(argv[++i]);
        else if (a == "--repeat" && i + 1 < argc) repeat = std::max(1, std::atoi(argv[++i]));
        else if (a == "--rules" && i + 1 < argc) rules_path = argv[++i];
        else if (a == "--output-dir" && i + 1 < argc) output_dir = argv[++i];
        else if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
    }
    auto db = std::make_shared<SignatureDatabase>();
    const std::string sig = SignatureDatabase::locateDefaultFile(executableDirectory());
    if (!sig.empty()) db->loadFromFile(sig);
    RuleSet rules;
    if (!rules_path.empty() && !rules.loadFromFile(rules_path).ok()) {
        std::fprintf(stderr, "cannot load rules %s\n", rules_path.c_str());
        return 5;
    }
    const int64_t size = fileSize(input);
    std::printf("Benchmark: %s (%s), hardware threads: %u, repeat: %d%s\n", input.c_str(), formatBytes(size > 0 ? static_cast<uint64_t>(size) : 0).c_str(),
                std::thread::hardware_concurrency(), repeat, rules_path.empty() ? "" : ", with filtering rules + PCAP export");
    std::printf("%-8s %-10s %-12s %-14s %-12s %-10s %-10s\n", "threads", "packets", "best (s)", "packets/s", "MB/s", "speedup", "peak RSS");
    std::ofstream csv;
    if (!csv_path.empty()) {
        csv.open(csv_path);
        csv << "threads,packets,best_seconds,packets_per_second,mbytes_per_second,speedup,peak_rss_mib\n";
    }
    double base = 0;
    std::string baseline_json;
    for (unsigned t : threads) {
        double best = 1e300;
        uint64_t packets = 0;
        uint64_t bytes = 0;
        for (int r = 0; r < repeat; ++r) {
            AnalysisOptions o;
            o.input_path = input;
            o.threads = t;
            o.signatures = db;
            o.rules = rules;
            o.keep_packet_index = false;
            o.max_completed_flows = 2000000;
            if (!rules_path.empty()) {
                o.output_path = (output_dir.empty() ? std::string(".") : output_dir) + "/bench_filtered_t" + std::to_string(t) + ".pcap";
                o.overwrite_output = true;
            }
            AnalysisSession s(o);
            const auto start = std::chrono::steady_clock::now();
            auto res = s.run();
            const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            if (!res) {
                std::fprintf(stderr, "run failed: %s\n", res.error().message.c_str());
                return 1;
            }
            packets = res->stats.packets;
            bytes = res->stats.bytes;
            best = std::min(best, secs);
            if (t == threads.front() && r == 0) baseline_json = std::to_string(res->stats.flows_created) + "/" + std::to_string(res->stats.applications.size());
        }
        if (base == 0) base = best;
        const double pps = packets / best;
        const double mbps = static_cast<double>(bytes) / best / 1e6;
        std::printf("%-8u %-10llu %-12.3f %-14.0f %-12.1f %-10.2fx %-8.0f MiB\n", t, static_cast<unsigned long long>(packets), best, pps, mbps, base / best, peakRssMiB());
        if (csv.is_open()) csv << t << ',' << packets << ',' << best << ',' << pps << ',' << mbps << ',' << base / best << ',' << peakRssMiB() << '\n';
    }
    std::printf("(flows/applications in the first run: %s)\n", baseline_json.c_str());
    return 0;
}
