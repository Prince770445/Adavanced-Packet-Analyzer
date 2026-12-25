// SPDX-License-Identifier: MIT
// Fuzz harness for the untrusted-input parsers. The same entry point works
// with libFuzzer (clang -fsanitize=fuzzer) and with the built-in mutation
// driver below (any compiler), which replays and mutates packets from the
// fixture captures.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "apa/capture/capture_reader.hpp"
#include "apa/dpi/classifier.hpp"
#include "apa/dpi/signature_db.hpp"
#include "apa/flows/flow_table.hpp"
#include "apa/parsers/app_detector.hpp"
#include "apa/parsers/app_layer.hpp"
#include "apa/parsers/packet_parser.hpp"

using namespace apa;

namespace {

void exerciseAppParsers(ByteView payload) {
    bool more = false;
    std::size_t needed = 0;
    (void)tls::parse(payload, &more, &needed);
    (void)http::parse(payload);
    (void)dns::parse(payload, false);
    (void)dns::parse(payload, true);
    (void)dhcp::parse(payload);
    (void)quic::parse(payload);
    (void)ssh::parse(payload);
    (void)line_protocol::parseFtp(payload);
    (void)line_protocol::parseSmtp(payload);
    (void)line_protocol::parsePop3(payload);
    (void)line_protocol::parseImap(payload);
    (void)websocket::parseFrame(payload);
}

struct FuzzState {
    PacketParser parser;
    FlowTracker tracker;
    SignatureDatabase db;
    Classifier classifier{db};
    FuzzState() {
        db.loadFromJson(R"({"applications":[{"name":"A","domains":["example.com","a.b.c"]}]})");
    }
};

FuzzState& state() {
    static FuzzState s;
    return s;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
    if (size > 262144) return 0;
    FuzzState& st = state();
    RawPacket raw;
    raw.index = 1;
    raw.original_length = static_cast<uint32_t>(size);
    raw.data.assign(data, data + size);
    // First byte selects the link type so every parser path gets exercised.
    static const LinkType kLinks[] = {LinkType::Ethernet, LinkType::LinuxSll, LinkType::LinuxSll2, LinkType::Raw, LinkType::Null, LinkType::Ppp, LinkType::Ipv6};
    raw.link_type = kLinks[size ? data[0] % 7 : 0];
    ParsedPacket p = st.parser.parse(raw);
    (void)summarizePacket(p, nullptr);
    exerciseAppParsers(p.payload());
    exerciseAppParsers(ByteView(raw.data));
    FlowTracker::Update u;
    if (st.tracker.track(p, u)) {
        AppLayerInfo app = detectApplicationLayer(p, p.payload());
        std::vector<DnsAnswerRecord> answers;
        st.classifier.apply(*u.flow, app, u.direction, &answers);
        st.classifier.applyPortFallback(*u.flow, u.flow->transport, u.flow->initiatorPort(), u.flow->responderPort());
        (void)summarizePacket(p, &app);
    }
    if (st.tracker.table().size() > 5000) st.tracker.table().flush();
    return 0;
}

#ifndef APA_LIBFUZZER
// ---------------------------------------------------------------------------
// Built-in driver: seeds from fixture captures, deterministic mutations.
// Usage: apa_fuzz_parsers [iterations] [fixture_dir] [seed]
// ---------------------------------------------------------------------------
int main(int argc, char** argv) {
    const long iterations = argc > 1 ? std::atol(argv[1]) : 20000;
    const std::string fixtures = argc > 2 ? argv[2] : "tests/fixtures";
    const unsigned seed = argc > 3 ? static_cast<unsigned>(std::atoi(argv[3])) : 1234u;
    std::vector<std::vector<uint8_t>> seeds;
    for (const char* name : {"basic_dpi.pcap", "misc_protocols.pcap", "malformed.pcap", "ipv6_mixed.pcap", "tcp_anomalies.pcap", "fragments.pcap"}) {
        auto r = openCaptureFile(fixtures + "/" + name);
        if (!r) continue;
        RawPacket p;
        while (r.value()->next(p) == ReadStatus::Ok) seeds.push_back(p.data);
    }
    if (seeds.empty()) {
        std::fprintf(stderr, "no seed packets found under %s\n", fixtures.c_str());
        return 2;
    }
    std::mt19937 rng(seed);
    const auto start = std::chrono::steady_clock::now();
    long done = 0;
    for (; done < iterations; ++done) {
        std::vector<uint8_t> input = seeds[rng() % seeds.size()];
        const unsigned mutations = 1 + rng() % 8;
        for (unsigned m = 0; m < mutations && !input.empty(); ++m) {
            switch (rng() % 7) {
                case 0: input[rng() % input.size()] = static_cast<uint8_t>(rng()); break;              // byte flip
                case 1: input[rng() % input.size()] ^= static_cast<uint8_t>(1u << (rng() % 8)); break;  // bit flip
                case 2: input.resize(rng() % (input.size() + 1)); break;                                 // truncate
                case 3: input.insert(input.begin() + static_cast<std::ptrdiff_t>(rng() % (input.size() + 1)), static_cast<uint8_t>(rng())); break;
                case 4: input.erase(input.begin() + static_cast<std::ptrdiff_t>(rng() % input.size())); break;
                case 5: {  // set a length-looking field to an extreme value
                    const std::size_t pos = rng() % input.size();
                    input[pos] = (rng() & 1) ? 0xFF : 0x00;
                    if (pos + 1 < input.size()) input[pos + 1] = (rng() & 1) ? 0xFF : 0x00;
                    break;
                }
                default: {  // splice two seeds
                    const auto& other = seeds[rng() % seeds.size()];
                    const std::size_t cut = rng() % (input.size() + 1);
                    input.resize(cut);
                    input.insert(input.end(), other.begin(), other.begin() + static_cast<std::ptrdiff_t>(rng() % (other.size() + 1)));
                    break;
                }
            }
        }
        LLVMFuzzerTestOneInput(input.data(), input.size());
    }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::printf("fuzz: %ld mutated inputs from %zu seed packets in %.2f s (%.0f exec/s), no crash\n", done, seeds.size(), secs, secs > 0 ? done / secs : 0.0);
    return 0;
}
#endif
