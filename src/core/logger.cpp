// SPDX-License-Identifier: MIT
#include "apa/core/logger.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>

#include "apa/core/result.hpp"
#include "apa/core/sanitize.hpp"

namespace apa {

const char* logLevelName(LogLevel level) {
    switch (level) {
        case LogLevel::Trace: return "TRACE";
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warning: return "WARN";
        case LogLevel::Error: return "ERROR";
        case LogLevel::Off: return "OFF";
    }
    return "?";
}

const char* errorCodeName(ErrorCode code) {
    switch (code) {
        case ErrorCode::None: return "OK";
        case ErrorCode::FileNotFound: return "FileNotFound";
        case ErrorCode::FileOpenFailed: return "FileOpenFailed";
        case ErrorCode::InvalidFormat: return "InvalidFormat";
        case ErrorCode::Truncated: return "Truncated";
        case ErrorCode::Corrupt: return "Corrupt";
        case ErrorCode::Unsupported: return "Unsupported";
        case ErrorCode::InvalidArgument: return "InvalidArgument";
        case ErrorCode::InvalidConfig: return "InvalidConfig";
        case ErrorCode::OutputExists: return "OutputExists";
        case ErrorCode::IoError: return "IoError";
        case ErrorCode::NotAvailable: return "NotAvailable";
        case ErrorCode::Cancelled: return "Cancelled";
        case ErrorCode::Internal: return "Internal";
    }
    return "Unknown";
}

struct Logger::Impl {
    std::mutex mutex;
    std::atomic<LogLevel> level{LogLevel::Info};
    std::vector<Sink> sinks;
    bool stderr_enabled = true;
    std::ofstream file;
};

Logger::Logger() : impl_(std::make_unique<Impl>()) {}

Logger& Logger::instance() {
    static Logger logger;
    return logger;
}

void Logger::setLevel(LogLevel level) { impl_->level.store(level); }
LogLevel Logger::level() const noexcept { return impl_->level.load(); }

void Logger::addSink(Sink sink) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->sinks.push_back(std::move(sink));
}

void Logger::clearSinks() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->sinks.clear();
}

void Logger::enableStderr(bool enabled) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->stderr_enabled = enabled;
}

bool Logger::openFile(const std::string& path) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->file.open(path, std::ios::app);
    return impl_->file.is_open();
}

void Logger::log(LogLevel level, std::string_view component, std::string_view message) {
    if (level < impl_->level.load()) return;
    const std::string safe = sanitizeForDisplay(message, 2000);
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->stderr_enabled || impl_->file.is_open()) {
        const auto now = std::chrono::system_clock::now();
        const std::time_t t = std::chrono::system_clock::to_time_t(now);
        std::tm tm{};
#if defined(_WIN32)
        localtime_s(&tm, &t);
#else
        localtime_r(&t, &tm);
#endif
        char stamp[32];
        std::snprintf(stamp, sizeof stamp, "%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec);
        if (impl_->stderr_enabled) {
            std::fprintf(stderr, "[%s] %-5s %.*s: %s\n", stamp, logLevelName(level), static_cast<int>(component.size()),
                         component.data(), safe.c_str());
            std::fflush(stderr);
        }
        if (impl_->file.is_open()) {
            impl_->file << '[' << stamp << "] " << logLevelName(level) << ' ' << component << ": " << safe << '\n';
            impl_->file.flush();
        }
    }
    for (auto& sink : impl_->sinks) sink(level, component, safe);
}

}  // namespace apa
