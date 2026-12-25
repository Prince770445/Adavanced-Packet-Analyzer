// SPDX-License-Identifier: MIT
// Selects and runs application-layer parsers for a transport payload, using
// payload signatures first and port numbers only as a hint.
#pragma once

#include <string>

#include "apa/parsers/app_layer.hpp"
#include "apa/parsers/layers.hpp"

namespace apa {

struct AppDetectHints {
    Protocol flow_protocol = Protocol::Unknown;  // protocol already identified for this flow (if any)
    bool websocket = false;                      // flow completed a WebSocket upgrade
    bool from_initiator = true;                  // direction relative to the flow initiator
};

// Runs the parsers on `payload` (normally pkt.payload() or reassembled stream data).
AppLayerInfo detectApplicationLayer(const ParsedPacket& pkt, ByteView payload, const AppDetectHints& hints = {});

// Protocol guess from well-known ports only (used as "Inferred" evidence).
Protocol protocolFromPorts(Protocol transport, uint16_t src_port, uint16_t dst_port);

// One-line description for the packet list ("Info" column).
std::string summarizePacket(const ParsedPacket& pkt, const AppLayerInfo* app);

}  // namespace apa
