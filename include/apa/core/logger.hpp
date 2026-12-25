// SPDX-License-Identifier: MIT
// Thread-safe leveled logger with pluggable sinks (stderr, file, callback).
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace apa {

enum class LogLevel : uint8_t { Trace = 0, Debug, Info, Warning, Error, Off };

const char* logLevelName(LogLevel level);

class Logger {
public:
    using Sink = std::function<void(LogLevel, std::string_view component, std::string_view message)>;

    static Logger& instance();

    void setLevel(LogLevel level);
    [[nodiscard]] LogLevel level() const noexcept;
    void addSink(Sink sink);
    void clearSinks();
    // Writes to stderr; enabled by default. ASCII only so it renders on any console.
    void enableStderr(bool enabled);
    // Opens a log file (append). Returns false on failure.
    bool openFile(const std::string& path);

    void log(LogLevel level, std::string_view component, std::string_view message);

private:
    Logger();
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#define APA_LOG(level, component, message) ::apa::Logger::instance().log((level), (component), (message))
#define APA_LOG_DEBUG(component, message) APA_LOG(::apa::LogLevel::Debug, component, message)
#define APA_LOG_INFO(component, message) APA_LOG(::apa::LogLevel::Info, component, message)
#define APA_LOG_WARN(component, message) APA_LOG(::apa::LogLevel::Warning, component, message)
#define APA_LOG_ERROR(component, message) APA_LOG(::apa::LogLevel::Error, component, message)

}  // namespace apa
