// SPDX-License-Identifier: MIT
// Small portable file helpers (UTF-8 paths on Windows, existence checks).
#pragma once

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>

namespace apa {

struct FileCloser {
    void operator()(std::FILE* f) const noexcept {
        if (f) std::fclose(f);
    }
};
using FilePtr = std::unique_ptr<std::FILE, FileCloser>;

// Opens a file with a UTF-8 path on every platform. mode as for fopen ("rb", "wb", ...).
FilePtr openFile(const std::string& utf8_path, const char* mode);

bool fileExists(const std::string& utf8_path);
bool isDirectory(const std::string& utf8_path);
// Size in bytes, or -1 when unknown.
int64_t fileSize(const std::string& utf8_path);
std::string readTextFile(const std::string& utf8_path, bool* ok = nullptr);
bool writeTextFile(const std::string& utf8_path, const std::string& content);
std::string baseName(const std::string& path);
std::string directoryName(const std::string& path);
// Replaces or appends an extension ("report.html").
std::string withExtension(const std::string& path, const std::string& extension);
// Returns path, or path with " (1)", " (2)", ... inserted before the extension if it already exists.
std::string uniquePath(const std::string& path);
// Directory containing the running executable (UTF-8), or "." when unknown.
std::string executableDirectory();

}  // namespace apa
