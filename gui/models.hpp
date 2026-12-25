// SPDX-License-Identifier: MIT
// Table models over the analysis result. They index into the result vectors
// (no per-row copies) and implement their own filtering/sorting so that
// millions of rows stay responsive.
#pragma once

#include <QAbstractTableModel>
#include <QString>
#include <memory>
#include <vector>

#include "apa/engine/analysis_session.hpp"

namespace gui {

class PacketListModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column { No, Time, Source, Destination, SrcPort, DstPort, Protocol, Application, Length, Info, ColumnCount };

    explicit PacketListModel(QObject* parent = nullptr);
    void setResult(std::shared_ptr<const apa::AnalysisResult> result);
    // Query syntax: free text (matches address/app/info) and key:value terms
    // (ip:, src:, dst:, port:, proto:, app:, flow:, excluded, retained, warnings).
    void setFilter(const QString& query);
    void sort(int column, Qt::SortOrder order) override;

    int rowCount(const QModelIndex& = {}) const override { return static_cast<int>(rows_.size()); }
    int columnCount(const QModelIndex& = {}) const override { return ColumnCount; }
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;

    const apa::PacketRecord* record(int row) const;
    int rowForPacketIndex(uint64_t packet_index) const;
    [[nodiscard]] std::size_t totalRows() const { return result_ ? result_->packets.size() : 0; }

private:
    void rebuild();
    bool matches(const apa::PacketRecord& p) const;

    std::shared_ptr<const apa::AnalysisResult> result_;
    std::vector<uint32_t> rows_;
    struct Term { QString key, value; };
    std::vector<Term> terms_;
    QString free_text_;
    int sort_column_ = No;
    Qt::SortOrder sort_order_ = Qt::AscendingOrder;
};

class FlowListModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column { Id, Initiator, Responder, Protocol, Application, Confidence, Packets, Bytes, Upload, Download, Duration, State, Name, ColumnCount };
    enum class Scope { All, Active, Completed };

    explicit FlowListModel(QObject* parent = nullptr);
    void setFlows(std::vector<apa::FlowSummary> flows);
    void setFilter(const QString& text, Scope scope);
    void sort(int column, Qt::SortOrder order) override;
    int rowCount(const QModelIndex& = {}) const override { return static_cast<int>(rows_.size()); }
    int columnCount(const QModelIndex& = {}) const override { return ColumnCount; }
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    const apa::FlowSummary* flow(int row) const;

private:
    void rebuild();
    std::vector<apa::FlowSummary> flows_;
    std::vector<uint32_t> rows_;
    QString filter_;
    Scope scope_ = Scope::All;
    int sort_column_ = Id;
    Qt::SortOrder sort_order_ = Qt::AscendingOrder;
};

class ApplicationListModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column { Name, Category, Packets, Bytes, Share, Flows, Confirmed, Inferred, Upload, Download, ColumnCount };
    explicit ApplicationListModel(QObject* parent = nullptr);
    void setResult(std::shared_ptr<const apa::AnalysisResult> result);
    int rowCount(const QModelIndex& = {}) const override { return static_cast<int>(apps_.size()); }
    int columnCount(const QModelIndex& = {}) const override { return ColumnCount; }
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
    void sort(int column, Qt::SortOrder order) override;
    const apa::ApplicationStats* app(int row) const { return row >= 0 && row < static_cast<int>(apps_.size()) ? &apps_[static_cast<std::size_t>(row)] : nullptr; }

private:
    std::vector<apa::ApplicationStats> apps_;
    uint64_t total_bytes_ = 0;
};

QString protocolLabel(apa::Protocol p);
QString timestampLabel(const apa::Timestamp& ts);

}  // namespace gui
