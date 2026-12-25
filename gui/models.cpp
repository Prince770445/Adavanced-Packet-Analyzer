// SPDX-License-Identifier: MIT
#include "models.hpp"

#include <QBrush>
#include <QColor>
#include <algorithm>

#include "apa/reporting/report.hpp"
#include "app_context.hpp"
#include "theme.hpp"

namespace gui {

QString protocolLabel(apa::Protocol p) { return QString::fromLatin1(apa::protocolName(p)); }
QString timestampLabel(const apa::Timestamp& ts) { return QString::fromStdString(ts.toIsoString()); }

namespace {
QString addr(const apa::IpAddress& a) { return a.isValid() ? QString::fromStdString(a.toString()) : QStringLiteral("-"); }
}  // namespace

// ---------------------------------------------------------------------------
// PacketListModel
// ---------------------------------------------------------------------------

PacketListModel::PacketListModel(QObject* parent) : QAbstractTableModel(parent) {}

void PacketListModel::setResult(std::shared_ptr<const apa::AnalysisResult> result) {
    beginResetModel();
    result_ = std::move(result);
    rebuild();
    endResetModel();
}

void PacketListModel::setFilter(const QString& query) {
    terms_.clear();
    free_text_.clear();
    QStringList words;
    for (const QString& w : query.split(' ', Qt::SkipEmptyParts)) {
        const int colon = w.indexOf(':');
        if (colon > 0) terms_.push_back(Term{w.left(colon).toLower(), w.mid(colon + 1).toLower()});
        else if (w.compare("excluded", Qt::CaseInsensitive) == 0 || w.compare("retained", Qt::CaseInsensitive) == 0 || w.compare("warnings", Qt::CaseInsensitive) == 0) terms_.push_back(Term{w.toLower(), {}});
        else words << w.toLower();
    }
    free_text_ = words.join(' ');
    beginResetModel();
    rebuild();
    endResetModel();
}

bool PacketListModel::matches(const apa::PacketRecord& p) const {
    for (const Term& t : terms_) {
        const std::string value = t.value.toStdString();
        if (t.key == "excluded") { if (p.retained) return false; }
        else if (t.key == "retained") { if (!p.retained) return false; }
        else if (t.key == "warnings") { if (p.warning_count == 0) return false; }
        else if (t.key == "ip") { if (p.src.toString() != value && p.dst.toString() != value) return false; }
        else if (t.key == "src") { if (p.src.toString() != value) return false; }
        else if (t.key == "dst") { if (p.dst.toString() != value) return false; }
        else if (t.key == "port") { if (std::to_string(p.src_port) != value && std::to_string(p.dst_port) != value) return false; }
        else if (t.key == "proto" || t.key == "protocol") { if (QString::fromLatin1(apa::protocolName(p.protocol)).toLower() != t.value) return false; }
        else if (t.key == "app" || t.key == "application") { if (QString::fromStdString(p.application).toLower() != t.value && !QString::fromStdString(p.application).toLower().contains(t.value)) return false; }
        else if (t.key == "flow") { if (std::to_string(p.flow_id) != value) return false; }
        else if (t.key == "len" || t.key == "length") { if (std::to_string(p.length) != value) return false; }
        else return false;  // unknown key: nothing matches, which makes typos visible
    }
    if (!free_text_.isEmpty()) {
        const QString hay = (QString::fromStdString(p.src.toString()) + ' ' + QString::fromStdString(p.dst.toString()) + ' ' + QString::fromStdString(p.application) + ' ' +
                             QString::fromLatin1(apa::protocolName(p.protocol)) + ' ' + QString::fromStdString(p.info)).toLower();
        for (const QString& w : free_text_.split(' ', Qt::SkipEmptyParts))
            if (!hay.contains(w)) return false;
    }
    return true;
}

void PacketListModel::rebuild() {
    rows_.clear();
    if (!result_) return;
    const auto& packets = result_->packets;
    rows_.reserve(packets.size());
    const bool filtered = !terms_.empty() || !free_text_.isEmpty();
    for (uint32_t i = 0; i < packets.size(); ++i)
        if (!filtered || matches(packets[i])) rows_.push_back(i);
    if (sort_column_ != No || sort_order_ != Qt::AscendingOrder) sort(sort_column_, sort_order_);
}

void PacketListModel::sort(int column, Qt::SortOrder order) {
    sort_column_ = column;
    sort_order_ = order;
    if (!result_) return;
    const auto& packets = result_->packets;
    auto key_less = [&](uint32_t a, uint32_t b) {
        const auto& x = packets[a];
        const auto& y = packets[b];
        switch (column) {
            case Time: return x.timestamp < y.timestamp;
            case Source: return x.src < y.src;
            case Destination: return x.dst < y.dst;
            case SrcPort: return x.src_port < y.src_port;
            case DstPort: return x.dst_port < y.dst_port;
            case Protocol: return x.protocol < y.protocol;
            case Application: return x.application < y.application;
            case Length: return x.length < y.length;
            case Info: return x.info < y.info;
            default: return x.index < y.index;
        }
    };
    emit layoutAboutToBeChanged();
    if (order == Qt::AscendingOrder) std::stable_sort(rows_.begin(), rows_.end(), key_less);
    else std::stable_sort(rows_.begin(), rows_.end(), [&](uint32_t a, uint32_t b) { return key_less(b, a); });
    emit layoutChanged();
}

const apa::PacketRecord* PacketListModel::record(int row) const {
    if (!result_ || row < 0 || row >= static_cast<int>(rows_.size())) return nullptr;
    return &result_->packets[rows_[static_cast<std::size_t>(row)]];
}

int PacketListModel::rowForPacketIndex(uint64_t packet_index) const {
    if (!result_) return -1;
    for (std::size_t r = 0; r < rows_.size(); ++r)
        if (result_->packets[rows_[r]].index == packet_index) return static_cast<int>(r);
    return -1;
}

QVariant PacketListModel::data(const QModelIndex& index, int role) const {
    const apa::PacketRecord* p = record(index.row());
    if (!p) return {};
    if (role == Qt::DisplayRole) {
        switch (index.column()) {
            case No: return QString::number(p->index);
            case Time: return timestampLabel(p->timestamp).mid(11, 18);
            case Source: return addr(p->src);
            case Destination: return addr(p->dst);
            case SrcPort: return p->src_port ? QString::number(p->src_port) : QString();
            case DstPort: return p->dst_port ? QString::number(p->dst_port) : QString();
            case Protocol: return protocolLabel(p->protocol);
            case Application: {
                if (p->application.empty()) return QString();
                return QString::fromStdString(p->application) + (p->confidence == apa::Confidence::Inferred ? " (inferred)" : "");
            }
            case Length: return QString::number(p->length);
            case Info: return QString::fromStdString(p->info);
            default: return {};
        }
    }
    if (role == Qt::ToolTipRole) {
        QString tip = QString("Packet %1 at %2\nFlow %3, %4").arg(p->index).arg(timestampLabel(p->timestamp)).arg(p->flow_id).arg(p->retained ? "retained" : "EXCLUDED by filter");
        if (p->warning_count) tip += QString("\n%1 parser warning(s)").arg(p->warning_count);
        if (p->retransmission) tip += "\nTCP retransmission";
        if (p->out_of_order) tip += "\nTCP out-of-order";
        return tip;
    }
    if (role == Qt::ForegroundRole) {
        if (!p->retained) return QBrush(currentTheme().text_muted);
        if (p->warning_count) return QBrush(currentTheme().warning);
    }
    if (role == Qt::BackgroundRole && !p->retained) return QBrush(isDarkTheme() ? QColor("#3b1f1f") : QColor("#fee2e2"));
    if (role == Qt::TextAlignmentRole && (index.column() == No || index.column() == Length || index.column() == SrcPort || index.column() == DstPort)) return int(Qt::AlignRight | Qt::AlignVCenter);
    return {};
}

QVariant PacketListModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    static const char* names[] = {"No.", "Time", "Source", "Destination", "Src port", "Dst port", "Protocol", "Application", "Length", "Info"};
    return section < ColumnCount ? QString::fromLatin1(names[section]) : QString();
}

// ---------------------------------------------------------------------------
// FlowListModel
// ---------------------------------------------------------------------------

FlowListModel::FlowListModel(QObject* parent) : QAbstractTableModel(parent) {}

void FlowListModel::setFlows(std::vector<apa::FlowSummary> flows) {
    beginResetModel();
    flows_ = std::move(flows);
    rebuild();
    endResetModel();
}

void FlowListModel::setFilter(const QString& text, Scope scope) {
    filter_ = text.toLower();
    scope_ = scope;
    beginResetModel();
    rebuild();
    endResetModel();
}

void FlowListModel::rebuild() {
    rows_.clear();
    for (uint32_t i = 0; i < flows_.size(); ++i) {
        const auto& f = flows_[i];
        if (scope_ == Scope::Active && !f.active) continue;
        if (scope_ == Scope::Completed && f.active) continue;
        if (!filter_.isEmpty()) {
            const QString hay = (QString::fromStdString(f.initiator.toString()) + ' ' + QString::fromStdString(f.responder.toString()) + ' ' + QString::fromStdString(f.classification.application) + ' ' +
                                 QString::fromStdString(f.server_name) + ' ' + QString::fromStdString(f.dns_query) + ' ' + protocolLabel(f.app_protocol) + ' ' + QString::number(f.initiator_port) + ' ' + QString::number(f.responder_port)).toLower();
            if (!hay.contains(filter_)) continue;
        }
        rows_.push_back(i);
    }
    if (sort_column_ != Id || sort_order_ != Qt::AscendingOrder) sort(sort_column_, sort_order_);
}

void FlowListModel::sort(int column, Qt::SortOrder order) {
    sort_column_ = column;
    sort_order_ = order;
    auto less = [&](uint32_t a, uint32_t b) {
        const auto& x = flows_[a];
        const auto& y = flows_[b];
        switch (column) {
            case Initiator: return x.initiator < y.initiator;
            case Responder: return x.responder < y.responder;
            case Protocol: return x.app_protocol < y.app_protocol;
            case Application: return x.classification.application < y.classification.application;
            case Confidence: return x.classification.confidence < y.classification.confidence;
            case Packets: return x.packets() < y.packets();
            case Bytes: return x.bytes() < y.bytes();
            case Upload: return x.bytes_forward < y.bytes_forward;
            case Download: return x.bytes_reverse < y.bytes_reverse;
            case Duration: return x.durationSeconds() < y.durationSeconds();
            case State: return x.tcp_state < y.tcp_state;
            case Name: return x.server_name < y.server_name;
            default: return x.id < y.id;
        }
    };
    emit layoutAboutToBeChanged();
    if (order == Qt::AscendingOrder) std::stable_sort(rows_.begin(), rows_.end(), less);
    else std::stable_sort(rows_.begin(), rows_.end(), [&](uint32_t a, uint32_t b) { return less(b, a); });
    emit layoutChanged();
}

const apa::FlowSummary* FlowListModel::flow(int row) const {
    if (row < 0 || row >= static_cast<int>(rows_.size())) return nullptr;
    return &flows_[rows_[static_cast<std::size_t>(row)]];
}

QVariant FlowListModel::data(const QModelIndex& index, int role) const {
    const apa::FlowSummary* f = flow(index.row());
    if (!f) return {};
    if (role == Qt::DisplayRole) {
        switch (index.column()) {
            case Id: return QString::number(f->id);
            case Initiator: return addr(f->initiator) + ":" + QString::number(f->initiator_port);
            case Responder: return addr(f->responder) + ":" + QString::number(f->responder_port);
            case Protocol: return protocolLabel(f->app_protocol != apa::Protocol::Unknown ? f->app_protocol : f->transport);
            case Application: return f->classification.known() ? QString::fromStdString(f->classification.application) : QStringLiteral("unknown");
            case Confidence: return QString::fromLatin1(apa::confidenceName(f->classification.confidence));
            case Packets: return QString::number(f->packets());
            case Bytes: return formatBytesQ(f->bytes());
            case Upload: return formatBytesQ(f->bytes_forward);
            case Download: return formatBytesQ(f->bytes_reverse);
            case Duration: return QString::fromStdString(apa::formatDuration(f->durationSeconds()));
            case State: return f->transport == apa::Protocol::Tcp ? QString::fromLatin1(apa::tcpConnStateName(f->tcp_state)) : (f->active ? QStringLiteral("open") : QStringLiteral("done"));
            case Name: return QString::fromStdString(!f->server_name.empty() ? f->server_name : f->dns_query);
            default: return {};
        }
    }
    if (role == Qt::ToolTipRole) {
        return QString("Flow %1\n%2\nEvidence: %3\nFirst seen %4\nLast seen %5\nRetransmissions %6, out-of-order %7\nRetained %8 / excluded %9 packets")
            .arg(f->id).arg(QString::fromStdString(f->classification.application.empty() ? "unknown application" : f->classification.application))
            .arg(QString::fromStdString(f->classification.evidence_detail.empty() ? "-" : f->classification.evidence_detail))
            .arg(timestampLabel(f->first_seen), timestampLabel(f->last_seen)).arg(f->retransmissions).arg(f->out_of_order).arg(f->packets_retained).arg(f->packets_excluded);
    }
    if (role == Qt::ForegroundRole && index.column() == Confidence) {
        if (f->classification.confidence == apa::Confidence::Confirmed) return QBrush(currentTheme().success);
        if (f->classification.confidence == apa::Confidence::Inferred) return QBrush(currentTheme().warning);
        return QBrush(currentTheme().text_muted);
    }
    if (role == Qt::TextAlignmentRole && (index.column() == Packets || index.column() == Bytes || index.column() == Upload || index.column() == Download || index.column() == Duration || index.column() == Id)) return int(Qt::AlignRight | Qt::AlignVCenter);
    return {};
}

QVariant FlowListModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    static const char* names[] = {"#", "Initiator", "Responder", "Protocol", "Application", "Confidence", "Packets", "Bytes", "Upload", "Download", "Duration", "State", "Server name / DNS"};
    return section < ColumnCount ? QString::fromLatin1(names[section]) : QString();
}

// ---------------------------------------------------------------------------
// ApplicationListModel
// ---------------------------------------------------------------------------

ApplicationListModel::ApplicationListModel(QObject* parent) : QAbstractTableModel(parent) {}

void ApplicationListModel::setResult(std::shared_ptr<const apa::AnalysisResult> result) {
    beginResetModel();
    apps_.clear();
    total_bytes_ = 0;
    if (result) {
        for (const apa::ApplicationStats* a : apa::sortedApplications(result->stats)) {
            apps_.push_back(*a);
            total_bytes_ += a->bytes;
        }
    }
    endResetModel();
}

void ApplicationListModel::sort(int column, Qt::SortOrder order) {
    auto less = [&](const apa::ApplicationStats& x, const apa::ApplicationStats& y) {
        switch (column) {
            case Name: return x.name < y.name;
            case Category: return x.category < y.category;
            case Packets: return x.packets < y.packets;
            case Flows: return x.flows < y.flows;
            case Confirmed: return x.confirmed_flows < y.confirmed_flows;
            case Inferred: return x.inferred_flows < y.inferred_flows;
            case Upload: return x.upload_bytes < y.upload_bytes;
            case Download: return x.download_bytes < y.download_bytes;
            default: return x.bytes < y.bytes;
        }
    };
    emit layoutAboutToBeChanged();
    if (order == Qt::AscendingOrder) std::stable_sort(apps_.begin(), apps_.end(), less);
    else std::stable_sort(apps_.begin(), apps_.end(), [&](const auto& a, const auto& b) { return less(b, a); });
    emit layoutChanged();
}

QVariant ApplicationListModel::data(const QModelIndex& index, int role) const {
    const apa::ApplicationStats* a = app(index.row());
    if (!a) return {};
    if (role == Qt::DisplayRole) {
        switch (index.column()) {
            case Name: return a->name.empty() ? QStringLiteral("(unknown)") : QString::fromStdString(a->name);
            case Category: return QString::fromStdString(a->category);
            case Packets: return QString::number(a->packets);
            case Bytes: return formatBytesQ(a->bytes);
            case Share: return QString::number(total_bytes_ ? 100.0 * static_cast<double>(a->bytes) / static_cast<double>(total_bytes_) : 0.0, 'f', 1) + " %";
            case Flows: return QString::number(a->flows);
            case Confirmed: return QString::number(a->confirmed_flows);
            case Inferred: return QString::number(a->inferred_flows);
            case Upload: return formatBytesQ(a->upload_bytes);
            case Download: return formatBytesQ(a->download_bytes);
            default: return {};
        }
    }
    if (role == Qt::TextAlignmentRole && index.column() >= Packets) return int(Qt::AlignRight | Qt::AlignVCenter);
    return {};
}

QVariant ApplicationListModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    static const char* names[] = {"Application", "Category", "Packets", "Bytes", "Share", "Flows", "Confirmed", "Inferred", "Upload", "Download"};
    return section < ColumnCount ? QString::fromLatin1(names[section]) : QString();
}

}  // namespace gui
