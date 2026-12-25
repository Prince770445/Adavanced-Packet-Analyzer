// SPDX-License-Identifier: MIT
// Live capture through the libpcap API (Npcap on Windows, libpcap elsewhere).
// The library is loaded at run time, so the analyzer works without it and
// simply reports that live capture is unavailable.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "apa/capture/packet.hpp"
#include "apa/capture/pcap_writer.hpp"
#include "apa/core/result.hpp"

namespace apa {

struct CaptureDevice {
    std::string name;             // e.g. "\\Device\\NPF_{...}" or "eth0"
    std::string description;      // friendly name
    std::vector<std::string> addresses;
    bool loopback = false;
    bool up = true;
    bool wireless = false;
};

class PcapLibrary {
public:
    // Loads wpcap.dll / libpcap. Returns an error with guidance when absent.
    static Result<std::shared_ptr<PcapLibrary>> load();
    ~PcapLibrary();

    [[nodiscard]] std::string version() const;
    Result<std::vector<CaptureDevice>> listInterfaces() const;

    struct Api;  // function pointers (internal)
    [[nodiscard]] const Api& api() const noexcept { return *api_; }

private:
    PcapLibrary();
    void* handle_ = nullptr;
    std::unique_ptr<Api> api_;
};

struct LiveCaptureOptions {
    std::string interface_name;
    std::string output_path;      // optional: save packets to this PCAP file
    bool overwrite_output = false;
    std::string bpf_filter;       // optional capture filter (BPF syntax)
    double duration_seconds = 0;  // 0 = unlimited
    uint64_t packet_limit = 0;    // 0 = unlimited
    int snaplen = 262144;
    bool promiscuous = false;
    int buffer_size_mb = 16;
    int read_timeout_ms = 100;
};

struct LiveStats {
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t dropped = 0;         // dropped by the kernel/driver (buffer full)
    uint64_t if_dropped = 0;      // dropped by the interface
    double elapsed_seconds = 0;
    bool running = false;
    bool paused = false;
    LinkType link_type = LinkType::Ethernet;
};

class LiveCapture {
public:
    using PacketCallback = std::function<void(const RawPacket&)>;

    LiveCapture(std::shared_ptr<PcapLibrary> library, LiveCaptureOptions options);
    ~LiveCapture();
    LiveCapture(const LiveCapture&) = delete;
    LiveCapture& operator=(const LiveCapture&) = delete;

    // Opens the interface, applies the filter and starts the capture thread.
    Status start();
    void pause();
    void resume();
    void stop();      // asynchronous; wait() blocks until the thread finished
    void wait();

    void setPacketCallback(PacketCallback cb) { callback_ = std::move(cb); }
    [[nodiscard]] LiveStats statistics() const;
    [[nodiscard]] std::string lastError() const;
    [[nodiscard]] LinkType linkType() const noexcept { return link_type_; }
    [[nodiscard]] const LiveCaptureOptions& options() const noexcept { return options_; }

private:
    void run();

    std::shared_ptr<PcapLibrary> lib_;
    LiveCaptureOptions options_;
    void* handle_ = nullptr;  // pcap_t*
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> paused_{false};
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> packets_{0};
    std::atomic<uint64_t> bytes_{0};
    mutable std::mutex mutex_;
    std::string error_;
    LinkType link_type_ = LinkType::Ethernet;
    PcapWriter writer_;
    PacketCallback callback_;
    std::chrono::steady_clock::time_point started_;
    double elapsed_ = 0;
    uint64_t dropped_cache_ = 0;
    uint64_t ifdropped_cache_ = 0;
};

}  // namespace apa
