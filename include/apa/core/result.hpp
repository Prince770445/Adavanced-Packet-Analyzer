// SPDX-License-Identifier: MIT
// Minimal error/result types used across the library (no exceptions in hot paths).
#pragma once

#include <optional>
#include <string>
#include <utility>

namespace apa {

enum class ErrorCode {
    None = 0,
    FileNotFound,
    FileOpenFailed,
    InvalidFormat,
    Truncated,
    Corrupt,
    Unsupported,
    InvalidArgument,
    InvalidConfig,
    OutputExists,
    IoError,
    NotAvailable,
    Cancelled,
    Internal,
};

const char* errorCodeName(ErrorCode code);

struct Error {
    ErrorCode code = ErrorCode::None;
    std::string message;

    [[nodiscard]] bool ok() const noexcept { return code == ErrorCode::None; }
    [[nodiscard]] std::string toString() const { return std::string(errorCodeName(code)) + ": " + message; }
};

template <class T>
class Result {
public:
    Result(T value) : value_(std::move(value)) {}            // NOLINT(google-explicit-constructor)
    Result(Error error) : error_(std::move(error)) {}        // NOLINT(google-explicit-constructor)
    Result(ErrorCode code, std::string message) : error_(Error{code, std::move(message)}) {}

    [[nodiscard]] bool ok() const noexcept { return value_.has_value(); }
    explicit operator bool() const noexcept { return ok(); }
    [[nodiscard]] T& value() & { return *value_; }
    [[nodiscard]] const T& value() const& { return *value_; }
    [[nodiscard]] T&& value() && { return std::move(*value_); }
    [[nodiscard]] const Error& error() const noexcept { return error_; }
    T* operator->() { return &*value_; }
    const T* operator->() const { return &*value_; }
    T& operator*() { return *value_; }
    const T& operator*() const { return *value_; }

private:
    std::optional<T> value_;
    Error error_;
};

using Status = Error;  // Status::ok() == success

inline Status okStatus() { return Status{}; }
inline Status failStatus(ErrorCode code, std::string message) { return Status{code, std::move(message)}; }

}  // namespace apa
