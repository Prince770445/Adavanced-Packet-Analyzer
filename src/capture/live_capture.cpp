// SPDX-License-Identifier: MIT
#include "apa/capture/live_capture.hpp"

#include <chrono>
#include <cstring>

#include "apa/core/ip_address.hpp"
#include "apa/core/logger.hpp"
#include "apa/core/sanitize.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

namespace apa {

// ---------------------------------------------------------------------------
// Minimal libpcap ABI declarations (public API of libpcap / Npcap, BSD licensed).
// ---------------------------------------------------------------------------
extern "C" {
struct apa_pcap;
struct apa_pcap_pkthdr {
    struct timeval ts;
    uint32_t caplen;
    uint32_t len;
};
struct apa_pcap_addr {
    apa_pcap_addr* next;
    sockaddr* addr;
    sockaddr* netmask;
    sockaddr* broadaddr;
    sockaddr* dstaddr;
};
struct apa_pcap_if {
    apa_pcap_if* next;
    char* name;
    char* description;
    apa_pcap_addr* addresses;
    uint32_t flags;
};
struct apa_bpf_program {
    unsigned int bf_len;
    void* bf_insns;
};
struct apa_pcap_stat {
    unsigned int ps_recv;
    unsigned int ps_drop;
    unsigned int ps_ifdrop;
#if defined(_WIN32)
    unsigned int ps_capt;
    unsigned int ps_sent;
    unsigned int ps_netdrop;
#endif
};
}

struct PcapLibrary::Api {
    const char* (*lib_version)() = nullptr;
    int (*findalldevs)(apa_pcap_if**, char*) = nullptr;
    void (*freealldevs)(apa_pcap_if*) = nullptr;
    apa_pcap* (*create)(const char*, char*) = nullptr;
    int (*set_snaplen)(apa_pcap*, int) = nullptr;
    int (*set_promisc)(apa_pcap*, int) = nullptr;
    int (*set_timeout)(apa_pcap*, int) = nullptr;
    int (*set_buffer_size)(apa_pcap*, int) = nullptr;
    int (*activate)(apa_pcap*) = nullptr;
    int (*next_ex)(apa_pcap*, apa_pcap_pkthdr**, const unsigned char**) = nullptr;
    int (*compile)(apa_pcap*, apa_bpf_program*, const char*, int, uint32_t) = nullptr;
    int (*setfilter)(apa_pcap*, apa_bpf_program*) = nullptr;
    void (*freecode)(apa_bpf_program*) = nullptr;
    void (*breakloop)(apa_pcap*) = nullptr;
    void (*close)(apa_pcap*) = nullptr;
    char* (*geterr)(apa_pcap*) = nullptr;
    int (*datalink)(apa_pcap*) = nullptr;
    int (*stats)(apa_pcap*, apa_pcap_stat*) = nullptr;
};

namespace {

constexpr int kPcapErrbufSize = 256;
constexpr uint32_t kPcapIfLoopback = 0x1;
constexpr uint32_t kPcapIfUp = 0x2;
constexpr uint32_t kPcapIfWireless = 0x8;

void* loadLibraryHandle(std::string& how) {
#if defined(_WIN32)
    wchar_t sysdir[MAX_PATH];
    if (GetSystemDirectoryW(sysdir, MAX_PATH)) {
        std::wstring npcap = std::wstring(sysdir) + L"\\Npcap\\wpcap.dll";
        if (HMODULE h = LoadLibraryExW(npcap.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH)) { how = "Npcap"; return h; }
    }
    if (HMODULE h = LoadLibraryW(L"wpcap.dll")) { how = "wpcap.dll"; return h; }
    return nullptr;
#elif defined(__APPLE__)
    for (const char* name : {"libpcap.A.dylib", "libpcap.dylib"})
        if (void* h = dlopen(name, RTLD_NOW)) { how = name; return h; }
    return nullptr;
#else
    for (const char* name : {"libpcap.so.1", "libpcap.so.0.8", "libpcap.so"})
        if (void* h = dlopen(name, RTLD_NOW)) { how = name; return h; }
    return nullptr;
#endif
}

template <class Fn>
bool resolve(void* handle, const char* name, Fn& out) {
#if defined(_WIN32)
    out = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(handle), name)));
#else
    out = reinterpret_cast<Fn>(dlsym(handle, name));
#endif
    return out != nullptr;
}

std::string sockaddrToString(const sockaddr* sa) {
    if (!sa) return {};
    if (sa->sa_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(sa);
        return IpAddress::v4(reinterpret_cast<const uint8_t*>(&in->sin_addr)).toString();
    }
    if (sa->sa_family == AF_INET6) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(sa);
        return IpAddress::v6(reinterpret_cast<const uint8_t*>(&in6->sin6_addr)).toString();
    }
    return {};
}

}  // namespace

PcapLibrary::PcapLibrary() : api_(std::make_unique<Api>()) {}

PcapLibrary::~PcapLibrary() {
#if defined(_WIN32)
    if (handle_) FreeLibrary(static_cast<HMODULE>(handle_));
#else
    if (handle_) dlclose(handle_);
#endif
}

Result<std::shared_ptr<PcapLibrary>> PcapLibrary::load() {
    std::string how;
    void* handle = loadLibraryHandle(how);
    if (!handle) {
#if defined(_WIN32)
        return Error{ErrorCode::NotAvailable, "Npcap is not installed (wpcap.dll not found). Install Npcap from https://npcap.com to enable live capture; offline analysis works without it."};
#else
        return Error{ErrorCode::NotAvailable, "libpcap not found. Install libpcap (e.g. 'apt install libpcap0.8') to enable live capture; offline analysis works without it."};
#endif
    }
    std::shared_ptr<PcapLibrary> lib(new PcapLibrary());
    lib->handle_ = handle;
    Api& a = *lib->api_;
    const bool ok = resolve(handle, "pcap_lib_version", a.lib_version) && resolve(handle, "pcap_findalldevs", a.findalldevs) &&
                    resolve(handle, "pcap_freealldevs", a.freealldevs) && resolve(handle, "pcap_create", a.create) &&
                    resolve(handle, "pcap_set_snaplen", a.set_snaplen) && resolve(handle, "pcap_set_promisc", a.set_promisc) &&
                    resolve(handle, "pcap_set_timeout", a.set_timeout) && resolve(handle, "pcap_set_buffer_size", a.set_buffer_size) &&
                    resolve(handle, "pcap_activate", a.activate) && resolve(handle, "pcap_next_ex", a.next_ex) &&
                    resolve(handle, "pcap_compile", a.compile) && resolve(handle, "pcap_setfilter", a.setfilter) &&
                    resolve(handle, "pcap_freecode", a.freecode) && resolve(handle, "pcap_breakloop", a.breakloop) &&
                    resolve(handle, "pcap_close", a.close) && resolve(handle, "pcap_geterr", a.geterr) &&
                    resolve(handle, "pcap_datalink", a.datalink) && resolve(handle, "pcap_stats", a.stats);
    if (!ok) return Error{ErrorCode::NotAvailable, "the capture library (" + how + ") does not export the required libpcap functions"};
    APA_LOG_INFO("capture", "loaded capture library: " + std::string(a.lib_version()));
    return lib;
}

std::string PcapLibrary::version() const { return api_->lib_version ? sanitizeForDisplay(api_->lib_version(), 200) : std::string(); }

Result<std::vector<CaptureDevice>> PcapLibrary::listInterfaces() const {
    char errbuf[kPcapErrbufSize] = {0};
    apa_pcap_if* devs = nullptr;
    if (api_->findalldevs(&devs, errbuf) != 0) return Error{ErrorCode::IoError, "pcap_findalldevs failed: " + sanitizeForDisplay(errbuf, 200)};
    std::vector<CaptureDevice> out;
    for (apa_pcap_if* d = devs; d; d = d->next) {
        CaptureDevice dev;
        dev.name = d->name ? sanitizeForDisplay(d->name, 200) : "";
        dev.description = d->description ? sanitizeForDisplay(d->description, 200) : "";
        dev.loopback = (d->flags & kPcapIfLoopback) != 0;
        dev.up = (d->flags & kPcapIfUp) != 0;
        dev.wireless = (d->flags & kPcapIfWireless) != 0;
        for (apa_pcap_addr* a = d->addresses; a; a = a->next) {
            std::string s = sockaddrToString(a->addr);
            if (!s.empty()) dev.addresses.push_back(s);
        }
        out.push_back(std::move(dev));
    }
    api_->freealldevs(devs);
    return out;
}

// ---------------------------------------------------------------------------
// LiveCapture
// ---------------------------------------------------------------------------

LiveCapture::LiveCapture(std::shared_ptr<PcapLibrary> library, LiveCaptureOptions options) : lib_(std::move(library)), options_(std::move(options)) {}

LiveCapture::~LiveCapture() {
    stop();
    wait();
}

Status LiveCapture::start() {
    if (running_.load()) return failStatus(ErrorCode::InvalidArgument, "capture already running");
    if (options_.interface_name.empty()) return failStatus(ErrorCode::InvalidArgument, "no interface selected");
    const auto& api = lib_->api();
    char errbuf[kPcapErrbufSize] = {0};
    apa_pcap* p = api.create(options_.interface_name.c_str(), errbuf);
    if (!p) return failStatus(ErrorCode::IoError, "cannot open interface: " + sanitizeForDisplay(errbuf, 200));
    api.set_snaplen(p, options_.snaplen > 0 ? options_.snaplen : 262144);
    api.set_promisc(p, options_.promiscuous ? 1 : 0);
    api.set_timeout(p, options_.read_timeout_ms > 0 ? options_.read_timeout_ms : 100);
    api.set_buffer_size(p, (options_.buffer_size_mb > 0 ? options_.buffer_size_mb : 16) * 1024 * 1024);
    const int rc = api.activate(p);
    if (rc < 0) {
        std::string msg = sanitizeForDisplay(api.geterr(p), 200);
        api.close(p);
        return failStatus(ErrorCode::IoError, "cannot activate capture (" + std::to_string(rc) + "): " + msg + " - administrator rights or Npcap permissions may be required");
    }
    if (!options_.bpf_filter.empty()) {
        apa_bpf_program prog{};
        if (api.compile(p, &prog, options_.bpf_filter.c_str(), 1, 0xFFFFFFFFu) < 0) {
            std::string msg = sanitizeForDisplay(api.geterr(p), 200);
            api.close(p);
            return failStatus(ErrorCode::InvalidArgument, "invalid capture filter: " + msg);
        }
        const int frc = api.setfilter(p, &prog);
        api.freecode(&prog);
        if (frc < 0) {
            std::string msg = sanitizeForDisplay(api.geterr(p), 200);
            api.close(p);
            return failStatus(ErrorCode::IoError, "cannot apply capture filter: " + msg);
        }
    }
    link_type_ = linkTypeFromValue(static_cast<uint32_t>(api.datalink(p)));
    if (!options_.output_path.empty()) {
        PcapWriterOptions wo;
        wo.link_type = link_type_;
        wo.snaplen = static_cast<uint32_t>(options_.snaplen);
        wo.allow_overwrite = options_.overwrite_output;
        Status st = writer_.open(options_.output_path, wo);
        if (!st.ok()) {
            api.close(p);
            return st;
        }
    }
    handle_ = p;
    stop_.store(false);
    paused_.store(false);
    packets_.store(0);
    bytes_.store(0);
    running_.store(true);
    started_ = std::chrono::steady_clock::now();
    thread_ = std::thread(&LiveCapture::run, this);
    return okStatus();
}

void LiveCapture::run() {
    const auto& api = lib_->api();
    auto* p = static_cast<apa_pcap*>(handle_);
    RawPacket packet;
    uint64_t index = 0;
    while (!stop_.load()) {
        if (options_.duration_seconds > 0) {
            const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started_).count();
            if (elapsed >= options_.duration_seconds) break;
        }
        if (paused_.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }
        apa_pcap_pkthdr* hdr = nullptr;
        const unsigned char* data = nullptr;
        const int rc = api.next_ex(p, &hdr, &data);
        if (rc == 0) continue;          // timeout
        if (rc == -2) break;            // breakloop
        if (rc < 0) {
            std::lock_guard<std::mutex> lock(mutex_);
            error_ = sanitizeForDisplay(api.geterr(p), 200);
            break;
        }
        if (!hdr || !data || hdr->caplen > kMaxPacketBytes) continue;
        packet.index = ++index;
        packet.timestamp = Timestamp::fromMicros(static_cast<int64_t>(hdr->ts.tv_sec), static_cast<uint32_t>(hdr->ts.tv_usec));
        packet.original_length = hdr->len;
        packet.link_type = link_type_;
        packet.file_offset = 0;
        packet.data.assign(data, data + hdr->caplen);
        packets_.fetch_add(1);
        bytes_.fetch_add(hdr->len);
        if (writer_.isOpen()) {
            Status st = writer_.write(packet);
            if (!st.ok()) {
                std::lock_guard<std::mutex> lock(mutex_);
                error_ = st.message;
                break;
            }
        }
        if (callback_) callback_(packet);
        if (options_.packet_limit && packets_.load() >= options_.packet_limit) break;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        elapsed_ = std::chrono::duration<double>(std::chrono::steady_clock::now() - started_).count();
        apa_pcap_stat st{};
        if (api.stats(p, &st) == 0) {
            // Preserve driver drop counters for statistics().
            dropped_cache_ = st.ps_drop;
            ifdropped_cache_ = st.ps_ifdrop;
        }
        writer_.close();
        api.close(p);
        handle_ = nullptr;
    }
    running_.store(false);
}

void LiveCapture::pause() { paused_.store(true); }
void LiveCapture::resume() { paused_.store(false); }

void LiveCapture::stop() {
    stop_.store(true);
    std::lock_guard<std::mutex> lock(mutex_);
    if (handle_) lib_->api().breakloop(static_cast<apa_pcap*>(handle_));
}

void LiveCapture::wait() {
    if (thread_.joinable()) thread_.join();
}

LiveStats LiveCapture::statistics() const {
    LiveStats s;
    s.packets = packets_.load();
    s.bytes = bytes_.load();
    s.running = running_.load();
    s.paused = paused_.load();
    s.link_type = link_type_;
    std::lock_guard<std::mutex> lock(mutex_);
    if (handle_ && running_.load()) {
        apa_pcap_stat st{};
        if (lib_->api().stats(static_cast<apa_pcap*>(handle_), &st) == 0) {
            s.dropped = st.ps_drop;
            s.if_dropped = st.ps_ifdrop;
        }
        s.elapsed_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started_).count();
    } else {
        s.dropped = dropped_cache_;
        s.if_dropped = ifdropped_cache_;
        s.elapsed_seconds = elapsed_;
    }
    return s;
}

std::string LiveCapture::lastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return error_;
}

}  // namespace apa
