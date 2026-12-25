// SPDX-License-Identifier: MIT
#include "packet_inspector.hpp"

#include <QFont>
#include <QFontDatabase>
#include <QHeaderView>
#include <QLabel>
#include <QSplitter>
#include <QTabWidget>
#include <QVBoxLayout>

#include "apa/core/sanitize.hpp"
#include "apa/parsers/app_detector.hpp"
#include "apa/parsers/packet_parser.hpp"
#include "models.hpp"

namespace gui {

namespace {

QTreeWidgetItem* section(QTreeWidget* tree, const QString& title) {
    auto* item = new QTreeWidgetItem(tree, QStringList{title});
    item->setExpanded(true);
    QFont f = item->font(0);
    f.setBold(true);
    item->setFont(0, f);
    return item;
}

void field(QTreeWidgetItem* parent, const QString& name, const QString& value) { new QTreeWidgetItem(parent, QStringList{name, value}); }
QString s(const std::string& v) { return QString::fromStdString(v); }
QString hex16(uint16_t v) { return QString("0x%1").arg(v, 4, 16, QLatin1Char('0')); }

}  // namespace

PacketInspector::PacketInspector(QWidget* parent) : QWidget(parent) {
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* tabs = new QTabWidget(this);
    tree_ = new QTreeWidget(this);
    tree_->setColumnCount(2);
    tree_->setHeaderLabels({"Field", "Value"});
    tree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    tree_->setAlternatingRowColors(true);
    hex_ = new QPlainTextEdit(this);
    hex_->setReadOnly(true);
    hex_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    hex_->setLineWrapMode(QPlainTextEdit::NoWrap);
    warnings_ = new QPlainTextEdit(this);
    warnings_->setReadOnly(true);
    tabs->addTab(tree_, "Decoded layers");
    tabs->addTab(hex_, "Hex / ASCII");
    tabs->addTab(warnings_, "Parsing warnings");
    layout->addWidget(tabs);
}

void PacketInspector::clear() {
    tree_->clear();
    hex_->clear();
    warnings_->clear();
}

void PacketInspector::setRules(const apa::RuleSet& rules) { rules_ = rules; }

void PacketInspector::showPacket(apa::CaptureReader* reader, const apa::PacketRecord& record, const apa::AnalysisResult* result) {
    clear();
    if (!reader) {
        warnings_->setPlainText("The capture file is not available for random access (it may have been moved or deleted).");
        return;
    }
    apa::RawPacket raw;
    const apa::ReadStatus st = reader->readAt(record.file_offset, raw);
    if (st != apa::ReadStatus::Ok) {
        warnings_->setPlainText(QString("Cannot read packet bytes: %1 (%2)").arg(apa::readStatusName(st), s(reader->lastError())));
        return;
    }
    raw.index = record.index;
    populate(raw, record, result);
}

void PacketInspector::populate(const apa::RawPacket& raw, const apa::PacketRecord& record, const apa::AnalysisResult* result) {
    apa::PacketParser parser;
    apa::ParsedPacket p = parser.parse(raw);
    apa::AppLayerInfo app = apa::detectApplicationLayer(p, p.payload());

    QTreeWidgetItem* frame = section(tree_, QString("Frame %1: %2 bytes on wire, %3 bytes captured").arg(record.index).arg(raw.original_length).arg(raw.data.size()));
    field(frame, "Arrival time (UTC)", timestampLabel(raw.timestamp));
    field(frame, "Epoch time", s(raw.timestamp.toEpochString()));
    field(frame, "Link type", QString::fromLatin1(apa::linkTypeName(raw.link_type)));
    field(frame, "File offset", QString::number(raw.file_offset));
    field(frame, "Interface id", QString::number(raw.interface_id));
    if (record.flow_id) field(frame, "Flow", QString("#%1 (%2)").arg(record.flow_id).arg(record.direction == apa::FlowDirection::Forward ? "initiator -> responder" : "responder -> initiator"));
    field(frame, "Filter decision", record.retained ? "retained" : "EXCLUDED");
    if (record.rule_index >= 0 && result && static_cast<std::size_t>(record.rule_index) < result->filter_stats.per_rule.size()) {
        const auto& rs = result->filter_stats.per_rule[static_cast<std::size_t>(record.rule_index)];
        field(frame, "Matched rule", QString("%1 (%2) -> %3").arg(s(rs.rule_id), s(rs.rule_name), apa::ruleActionName(rs.action)));
    }
    if (result && !rules_.rules.empty()) {
        const apa::FlowSummary* flow = nullptr;
        for (const auto& f : result->flows)
            if (f.id == record.flow_id && record.flow_id) { flow = &f; break; }
        const apa::Decision d = apa::explainDecision(rules_, p, record, flow);
        field(frame, "Rule evaluation (current rules)", QString("%1%2 - %3").arg(apa::ruleActionName(d.action), d.rule ? " by " + s(d.rule->id) : QString(), s(d.reason)));
    }
    if (!record.application.empty()) field(frame, "Application", QString("%1 (%2)").arg(s(record.application), apa::confidenceName(record.confidence)));

    if (p.has_link) {
        QTreeWidgetItem* link = section(tree_, QString("%1").arg(QString::fromLatin1(apa::protocolName(p.link.protocol == apa::Protocol::Unknown ? apa::Protocol::Ethernet : p.link.protocol))));
        if (p.link.has_mac) {
            field(link, "Destination MAC", s(p.link.dst_mac.toString()) + (p.link.dst_mac.isBroadcast() ? " (broadcast)" : ""));
            field(link, "Source MAC", s(p.link.src_mac.toString()));
        }
        for (uint8_t i = 0; i < p.link.vlan_count; ++i) field(link, QString("VLAN tag %1").arg(i + 1), QString::number(p.link.vlan_ids[i]));
        if (p.link.ethertype) field(link, "EtherType", hex16(p.link.ethertype));
        field(link, "Header length", QString::number(p.link.header_length));
    }
    if (p.arp) {
        QTreeWidgetItem* a = section(tree_, "Address Resolution Protocol");
        field(a, "Opcode", p.arp->opcode == 1 ? "request (1)" : p.arp->opcode == 2 ? "reply (2)" : QString::number(p.arp->opcode));
        field(a, "Sender MAC", s(p.arp->sender_mac.toString()));
        field(a, "Sender IP", s(p.arp->sender_ip.toString()));
        field(a, "Target MAC", s(p.arp->target_mac.toString()));
        field(a, "Target IP", s(p.arp->target_ip.toString()));
    }
    if (p.has_network) {
        const auto& n = p.network;
        QTreeWidgetItem* net = section(tree_, n.version == 4 ? "Internet Protocol Version 4" : "Internet Protocol Version 6");
        field(net, "Source", s(n.src.toString()));
        field(net, "Destination", s(n.dst.toString()));
        field(net, n.version == 4 ? "Protocol" : "Next header", QString("%1 (%2)").arg(apa::ipProtocolName(n.ip_protocol)).arg(n.ip_protocol));
        field(net, n.version == 4 ? "TTL" : "Hop limit", QString::number(n.ttl));
        field(net, n.version == 4 ? "DSCP/ECN" : "Traffic class", QString::number(n.tos));
        field(net, "Header length", QString::number(n.header_length));
        field(net, "Total length", QString::number(n.total_length));
        if (n.version == 4) {
            field(net, "Identification", hex16(n.identification));
            field(net, "Flags", QString("%1%2").arg(n.dont_fragment ? "DF " : "").arg(n.more_fragments ? "MF" : ""));
            field(net, "Fragment offset", QString::number(n.fragment_offset));
            if (n.checksum_valid.has_value()) field(net, "Header checksum", *n.checksum_valid ? "correct" : "INCORRECT");
        } else {
            field(net, "Flow label", QString::number(n.flow_label));
            if (!n.extension_headers.empty()) {
                QStringList ext;
                for (auto e : n.extension_headers) ext << QString("%1 (%2)").arg(apa::ipProtocolName(e)).arg(e);
                field(net, "Extension headers", ext.join(", "));
            }
            if (n.isFragment()) field(net, "Fragment", QString("offset %1, id 0x%2%3").arg(n.fragment_offset).arg(n.fragment_id, 8, 16, QLatin1Char('0')).arg(n.more_fragments ? ", more" : ""));
        }
    }
    if (p.icmp) {
        QTreeWidgetItem* i = section(tree_, p.network.version == 6 ? "ICMPv6" : "ICMP");
        field(i, "Type", QString::number(p.icmp->type));
        field(i, "Code", QString::number(p.icmp->code));
        field(i, "Description", s(p.icmp->description));
        if (p.icmp->identifier || p.icmp->sequence) {
            field(i, "Identifier", QString::number(p.icmp->identifier));
            field(i, "Sequence", QString::number(p.icmp->sequence));
        }
    }
    if (p.has_transport) {
        const auto& t = p.transport;
        QTreeWidgetItem* tr = section(tree_, QString::fromLatin1(apa::protocolName(t.protocol)));
        field(tr, "Source port", QString::number(t.src_port));
        field(tr, "Destination port", QString::number(t.dst_port));
        if (t.protocol == apa::Protocol::Tcp) {
            std::string flags;
            apa::appendTcpFlags(t.flags, flags);
            field(tr, "Sequence number", QString::number(t.seq));
            field(tr, "Acknowledgment number", QString::number(t.ack));
            field(tr, "Flags", QString("%1 (0x%2)").arg(s(flags)).arg(t.flags, 2, 16, QLatin1Char('0')));
            field(tr, "Window", QString::number(t.window));
            field(tr, "Header length", QString::number(t.header_length));
            if (t.urgent_pointer) field(tr, "Urgent pointer", QString::number(t.urgent_pointer));
            if (t.options.mss) field(tr, "Option: MSS", QString::number(*t.options.mss));
            if (t.options.window_scale) field(tr, "Option: window scale", QString::number(*t.options.window_scale));
            if (t.options.sack_permitted) field(tr, "Option: SACK permitted", "yes");
            if (t.options.sack_blocks) field(tr, "Option: SACK blocks", QString::number(t.options.sack_blocks));
            if (t.options.timestamp_value) field(tr, "Option: timestamps", QString("%1 / %2").arg(*t.options.timestamp_value).arg(*t.options.timestamp_echo));
            if (record.retransmission) field(tr, "Analysis", "retransmission");
            else if (record.out_of_order) field(tr, "Analysis", "out-of-order segment");
        } else if (t.protocol == apa::Protocol::Udp) {
            field(tr, "Length", QString::number(t.udp_length));
        }
        if (t.checksum_valid.has_value()) field(tr, "Checksum", *t.checksum_valid ? "correct" : "INCORRECT");
        else field(tr, "Checksum", QString("0x%1 (not verified)").arg(t.checksum, 4, 16, QLatin1Char('0')));
        field(tr, "Payload", QString("%1 bytes").arg(p.payload_length));
    }
    if (app.identified()) {
        QTreeWidgetItem* a = section(tree_, QString::fromLatin1(apa::protocolName(app.protocol)));
        field(a, "Summary", s(app.summary));
        if (app.tls) {
            const auto& t = *app.tls;
            field(a, "Content type", QString::number(t.content_type));
            field(a, "Record version", QString::fromLatin1(apa::tls::versionName(t.record_version)));
            if (t.handshake_type) field(a, "Handshake type", QString::number(t.handshake_type));
            if (t.handshake_version) field(a, "Handshake version", QString::fromLatin1(apa::tls::versionName(t.handshake_version)));
            if (t.negotiated_version) field(a, t.handshake_type == 1 ? "Highest supported version" : "Negotiated version", QString::fromLatin1(apa::tls::versionName(t.negotiated_version)));
            if (!t.server_name.empty()) field(a, "Server Name Indication", s(t.server_name));
            if (t.has_ech) field(a, "Encrypted Client Hello", "present - the real server name is encrypted");
            if (!t.alpn.empty()) {
                QStringList l;
                for (const auto& x : t.alpn) l << s(x);
                field(a, "ALPN", l.join(", "));
            }
            if (!t.cipher_suites.empty()) {
                QStringList l;
                for (auto c : t.cipher_suites) {
                    const char* name = apa::tls::cipherSuiteName(c);
                    l << (*name ? QString::fromLatin1(name) : hex16(c));
                }
                field(a, QString("Cipher suites (%1)").arg(t.cipher_suites.size()), l.join(", "));
            }
            if (t.selected_cipher) {
                const char* name = apa::tls::cipherSuiteName(t.selected_cipher);
                field(a, "Selected cipher", *name ? QString::fromLatin1(name) : hex16(t.selected_cipher));
            }
            field(a, "Note", "Payload after the handshake is encrypted and is not decoded.");
        }
        if (app.http) {
            const auto& h = *app.http;
            if (h.is_request) { field(a, "Method", s(h.method)); field(a, "Target", s(h.target)); }
            if (h.is_response) { field(a, "Status", QString("%1 %2").arg(h.status_code).arg(s(h.reason))); }
            field(a, "Version", s(h.version));
            for (const auto& hdr : h.headers) field(a, s(hdr.name), s(hdr.value));
            if (!h.headers_complete) field(a, "Note", "headers continue in the next segment");
        }
        if (app.dns) {
            const auto& d = *app.dns;
            field(a, "Transaction id", hex16(d.transaction_id));
            field(a, "Type", d.is_response ? "response" : "query");
            field(a, "Response code", QString::fromLatin1(apa::dns::rcodeName(d.rcode)));
            for (const auto& q : d.questions) field(a, "Question", QString("%1 %2").arg(apa::dns::recordTypeName(q.type), s(q.name)));
            for (const auto& r : d.answers) field(a, QString("Answer (%1, TTL %2)").arg(apa::dns::recordTypeName(r.type)).arg(r.ttl), QString("%1 -> %2").arg(s(r.name), s(r.data)));
        }
        if (app.dhcp) {
            const auto& d = *app.dhcp;
            field(a, "Message type", QString::fromLatin1(apa::dhcp::messageTypeName(d.message_type)));
            field(a, "Transaction id", QString("0x%1").arg(d.transaction_id, 8, 16, QLatin1Char('0')));
            field(a, "Client MAC", s(d.client_mac.toString()));
            if (d.your_ip.isValid() && d.your_ip.toString() != "0.0.0.0") field(a, "Offered address", s(d.your_ip.toString()));
            if (d.requested_ip.isValid()) field(a, "Requested address", s(d.requested_ip.toString()));
            if (!d.hostname.empty()) field(a, "Host name", s(d.hostname));
        }
        if (app.quic) {
            const auto& q = *app.quic;
            field(a, "Version", QString("0x%1").arg(q.version, 8, 16, QLatin1Char('0')));
            field(a, "Destination connection id", s(q.dcid_hex));
            if (!q.scid_hex.empty()) field(a, "Source connection id", s(q.scid_hex));
            field(a, "Note", "QUIC payloads are encrypted; only header metadata is shown.");
        }
        if (app.ssh) field(a, "Identification", s(app.ssh->banner));
        if (app.line) {
            field(a, app.line->is_response ? "Response" : "Command", s(app.line->first_line));
        }
        if (app.websocket) {
            field(a, "FIN", app.websocket->fin ? "yes" : "no");
            field(a, "Opcode", QString::number(app.websocket->opcode));
            field(a, "Masked", app.websocket->masked ? "yes" : "no");
            field(a, "Payload length", QString::number(app.websocket->payload_length));
        }
    } else if (p.payload_length > 0) {
        QTreeWidgetItem* d = section(tree_, "Data");
        field(d, "Length", QString("%1 bytes (not decoded)").arg(p.payload_length));
    }

    hex_->setPlainText(s(apa::hexDump(raw.data)));
    QString w;
    for (const auto& warn : p.warnings) w += QString("[%1] %2\n").arg(apa::parseWarningName(warn.code), s(warn.message));
    if (raw.isSliced()) w += QString("Capture stored only %1 of %2 bytes (snapshot length).\n").arg(raw.data.size()).arg(raw.original_length);
    warnings_->setPlainText(w.isEmpty() ? "No parsing warnings." : w);
}

}  // namespace gui
