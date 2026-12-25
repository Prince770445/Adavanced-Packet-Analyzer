// SPDX-License-Identifier: MIT
#include "apa/core/file_util.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#else
#include <unistd.h>
#endif

namespace apa {

namespace {
std::filesystem::path toPath(const std::string& utf8) {
    // Interpreting the bytes as UTF-8 yields correct UTF-16 paths on Windows.
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
}
}  // namespace

FilePtr openFile(const std::string& utf8_path, const char* mode) {
#if defined(_WIN32)
    const std::wstring wpath = toPath(utf8_path).wstring();
    std::wstring wmode;
    for (const char* m = mode; *m; ++m) wmode.push_back(static_cast<wchar_t>(*m));
    std::FILE* f = nullptr;
    if (_wfopen_s(&f, wpath.c_str(), wmode.c_str()) != 0) f = nullptr;
    return FilePtr(f);
#else
    return FilePtr(std::fopen(utf8_path.c_str(), mode));
#endif
}

bool fileExists(const std::string& utf8_path) {
    std::error_code ec;
    return std::filesystem::exists(toPath(utf8_path), ec) && !ec;
}

bool isDirectory(const std::string& utf8_path) {
    std::error_code ec;
    return std::filesystem::is_directory(toPath(utf8_path), ec) && !ec;
}

int64_t fileSize(const std::string& utf8_path) {
    std::error_code ec;
    auto size = std::filesystem::file_size(toPath(utf8_path), ec);
    if (ec) return -1;
    return static_cast<int64_t>(size);
}

std::string readTextFile(const std::string& utf8_path, bool* ok) {
    std::ifstream in(toPath(utf8_path), std::ios::binary);
    if (!in) {
        if (ok) *ok = false;
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (ok) *ok = true;
    return ss.str();
}

bool writeTextFile(const std::string& utf8_path, const std::string& content) {
    std::ofstream out(toPath(utf8_path), std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << content;
    return static_cast<bool>(out);
}

std::string baseName(const std::string& path) {
    auto name = toPath(path).filename().u8string();
    return std::string(reinterpret_cast<const char*>(name.c_str()));
}

std::string directoryName(const std::string& path) {
    auto parent = toPath(path).parent_path().u8string();
    return std::string(reinterpret_cast<const char*>(parent.c_str()));
}

std::string withExtension(const std::string& path, const std::string& extension) {
    auto p = toPath(path);
    p.replace_extension(extension);
    auto s = p.u8string();
    return std::string(reinterpret_cast<const char*>(s.c_str()));
}

std::string uniquePath(const std::string& path) {
    if (!fileExists(path)) return path;
    auto p = toPath(path);
    const auto stem = p.stem();
    const auto ext = p.extension();
    const auto dir = p.parent_path();
    for (int i = 1; i < 10000; ++i) {
        auto candidate = dir / (stem.u8string() + reinterpret_cast<const char8_t*>((" (" + std::to_string(i) + ")").c_str()) + ext.u8string());
        std::error_code ec;
        if (!std::filesystem::exists(candidate, ec)) {
            auto s = candidate.u8string();
            return std::string(reinterpret_cast<const char*>(s.c_str()));
        }
    }
    return path;
}

std::string executableDirectory() {
#if defined(_WIN32)
    wchar_t buf[32768];
    const DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return ".";
    auto dir = std::filesystem::path(buf).parent_path().u8string();
    return std::string(reinterpret_cast<const char*>(dir.c_str()));
#elif defined(__APPLE__)
    char buf[4096];
    uint32_t size = sizeof buf;
    if (_NSGetExecutablePath(buf, &size) != 0) return ".";
    return std::filesystem::path(buf).parent_path().string();
#else
    std::error_code ec;
    auto p = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return ".";
    return p.parent_path().string();
#endif
}

}  // namespace apa
