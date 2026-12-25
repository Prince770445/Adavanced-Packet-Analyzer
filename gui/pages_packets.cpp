// SPDX-License-Identifier: MIT
#include <QHBoxLayout>
#include <QHeaderView>
#include <QSplitter>
#include <QTimer>
#include <QVBoxLayout>

#include "pages.hpp"

namespace gui {

PacketsPage::PacketsPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel("Packet explorer", this);
    title->setObjectName("pageTitle");
    layout->addWidget(title);

    auto* bar = new QHBoxLayout();
    search_ = new QLineEdit(this);
    search_->setPlaceholderText("Search: free text, or  ip:1.2.3.4  src:  dst:  port:443  proto:tls  app:youtube  flow:12  excluded  retained  warnings");
    search_->setClearButtonEnabled(true);
    count_ = new QLabel(this);
    count_->setObjectName("muted");
    bar->addWidget(search_, 1);
    bar->addWidget(count_);
    layout->addLayout(bar);

    auto* splitter = new QSplitter(Qt::Vertical, this);
    model_ = new PacketListModel(this);
    table_ = new QTableView(splitter);
    table_->setModel(model_);
    table_->setSortingEnabled(true);
    table_->horizontalHeader()->setSortIndicator(PacketListModel::No, Qt::AscendingOrder);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setAlternatingRowColors(true);
    table_->verticalHeader()->setVisible(false);
    table_->verticalHeader()->setDefaultSectionSize(22);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setColumnWidth(PacketListModel::No, 70);
    table_->setColumnWidth(PacketListModel::Time, 150);
    table_->setColumnWidth(PacketListModel::Source, 170);
    table_->setColumnWidth(PacketListModel::Destination, 170);
    table_->setColumnWidth(PacketListModel::SrcPort, 70);
    table_->setColumnWidth(PacketListModel::DstPort, 70);
    table_->setColumnWidth(PacketListModel::Protocol, 90);
    table_->setColumnWidth(PacketListModel::Application, 150);
    table_->setColumnWidth(PacketListModel::Length, 70);
    inspector_ = new PacketInspector(splitter);
    splitter->addWidget(table_);
    splitter->addWidget(inspector_);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);

    auto* debounce = new QTimer(this);
    debounce->setSingleShot(true);
    debounce->setInterval(250);
    connect(search_, &QLineEdit::textChanged, debounce, qOverload<>(&QTimer::start));
    connect(debounce, &QTimer::timeout, this, [this] {
        model_->setFilter(search_->text());
        count_->setText(QString("%1 of %2 packets").arg(model_->rowCount()).arg(model_->totalRows()));
    });
    connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, &PacketsPage::onSelectionChanged);
}

void PacketsPage::showResult() {
    model_->setResult(ctx_->result());
    inspector_->clear();
    inspector_->setRules(ctx_->rules());
    auto r = ctx_->result();
    QString note = r ? QString("%1 of %2 packets").arg(model_->rowCount()).arg(model_->totalRows()) : QString();
    if (r && r->packet_index_truncated) note += QString("  (list limited to %1 packets - statistics cover all)").arg(r->packets.size());
    count_->setText(note);
}

void PacketsPage::onSelectionChanged() {
    const auto rows = table_->selectionModel()->selectedRows();
    if (rows.isEmpty()) { inspector_->clear(); return; }
    const apa::PacketRecord* rec = model_->record(rows.first().row());
    if (!rec) return;
    inspector_->showPacket(ctx_->reader(), *rec, ctx_->result().get());
}

void PacketsPage::selectPacket(uint64_t packet_index) {
    const int row = model_->rowForPacketIndex(packet_index);
    if (row < 0) return;
    table_->selectRow(row);
    table_->scrollTo(model_->index(row, 0), QAbstractItemView::PositionAtCenter);
}

void PacketsPage::focusOnFlow(uint64_t flow_id) {
    search_->setText(QString("flow:%1").arg(flow_id));
    model_->setFilter(search_->text());
    count_->setText(QString("%1 of %2 packets").arg(model_->rowCount()).arg(model_->totalRows()));
}

}  // namespace gui
