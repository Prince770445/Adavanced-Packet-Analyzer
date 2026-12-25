// SPDX-License-Identifier: MIT
// Report generation: console text, JSON, CSV (several tables) and a
// self-contained HTML report. All values come from AnalysisResult.
#pragma once

#include <string>
#include <vector>

#include "apa/core/result.hpp"
#include "apa/engine/analysis_session.hpp"

namespace apa {

struct ReportOptions {
    std::string title = "Advanced Packet Analyzer report";
    std::size_t top_n = 15;
    std::size_t max_packets_in_report = 0;  // JSON/CSV: 0 = no per-packet rows
    bool include_flows = true;
    bool privacy_notice = true;
};

// Human readable summary for the console (ASCII only).
std::string renderTextSummary(const AnalysisResult& result, const ReportOptions& options = {});
std::string renderTextProtocols(const AnalysisResult& result);
std::string renderTextApplications(const AnalysisResult& result);
std::string renderTextFlows(const AnalysisResult& result, std::size_t max_rows);
std::string renderTextPackets(const AnalysisResult& result, std::size_t max_rows);
std::string renderTextFilterStats(const AnalysisResult& result);

std::string renderJsonReport(const AnalysisResult& result, const ReportOptions& options = {});
std::string renderHtmlReport(const AnalysisResult& result, const ReportOptions& options = {});

// CSV tables. Each function returns the CSV text for one table.
std::string renderCsvPackets(const AnalysisResult& result, std::size_t max_rows = 0);
std::string renderCsvFlows(const AnalysisResult& result);
std::string renderCsvApplications(const AnalysisResult& result);
std::string renderCsvProtocols(const AnalysisResult& result);
std::string renderCsvEndpoints(const AnalysisResult& result, std::size_t max_rows = 0);

// Writes `<base>_packets.csv`, `<base>_flows.csv`, ... Returns the files written.
Result<std::vector<std::string>> writeCsvReportSet(const AnalysisResult& result, const std::string& base_path, bool overwrite, std::size_t max_packet_rows = 0);

// Convenience: writes text to a file, refusing to overwrite unless allowed.
Status writeReportFile(const std::string& path, const std::string& content, bool overwrite);

// Sorted helpers shared by GUI and reports.
std::vector<std::pair<IpAddress, EndpointStats>> topEndpoints(const CaptureStatistics& stats, bool by_sent, std::size_t n);
std::vector<const ApplicationStats*> sortedApplications(const CaptureStatistics& stats);

}  // namespace apa
