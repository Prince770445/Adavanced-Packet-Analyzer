// SPDX-License-Identifier: MIT
#include <QBarCategoryAxis>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHorizontalBarSeries>
#include <QBarSet>
#include <QSplitter>
#include <QValueAxis>
#include <QVBoxLayout>

#include "apa/reporting/report.hpp"
#include "pages.hpp"
#include "theme.hpp"

namespace gui {

// ---------------------------------------------------------------------------
// FlowsPage
// ---------------------------------------------------------------------------

FlowsPage::FlowsPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel("Network flows", this);
    title->setObjectName("pageTitle");
    layout->addWidget(title);
    auto* bar = new QHBoxLayout();
    search_ = new QLineEdit(this);
    search_->setPlaceholderText("Filter flows by address, port, application, protocol or server name");
    search_->setClearButtonEnabled(true);
    scope_ = new QComboBox(this);
    scope_->addItems({"All flows", "Active at end of capture", "Completed"});
    count_ = new QLabel(this);
    count_->setObjectName("muted");
    auto* show_packets = new QPushButton("Show packets of flow", this);
    bar->addWidget(search_, 1);
    bar->addWidget(scope_);
    bar->addWidget(count_);
    bar->addWidget(show_packets);
    layout->addLayout(bar);

    auto* splitter = new QSplitter(Qt::Vertical, this);
    model_ = new FlowListModel(this);
    table_ = new QTableView(splitter);
    table_->setModel(model_);
    table_->setSortingEnabled(true);
    table_->horizontalHeader()->setSortIndicator(FlowListModel::Id, Qt::AscendingOrder);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setAlternatingRowColors(true);
    table_->verticalHeader()->setVisible(false);
    table_->verticalHeader()->setDefaultSectionSize(22);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setColumnWidth(FlowListModel::Initiator, 190);
    table_->setColumnWidth(FlowListModel::Responder, 190);
    details_ = new QTextEdit(splitter);
    details_->setReadOnly(true);
    splitter->addWidget(table_);
    splitter->addWidget(details_);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 1);
    layout->addWidget(splitter, 1);

    auto applyFilter = [this] {
        model_->setFilter(search_->text(), static_cast<FlowListModel::Scope>(scope_->currentIndex()));
        count_->setText(QString("%1 flows").arg(model_->rowCount()));
    };
    connect(search_, &QLineEdit::textChanged, this, applyFilter);
    connect(scope_, &QComboBox::currentIndexChanged, this, applyFilter);
    connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, &FlowsPage::updateDetails);
    connect(show_packets, &QPushButton::clicked, this, [this] {
        const auto rows = table_->selectionModel()->selectedRows();
        if (rows.isEmpty()) return;
        if (const apa::FlowSummary* f = model_->flow(rows.first().row())) emit showPacketsOfFlow(f->id);
    });
}

void FlowsPage::showResult() {
    auto r = ctx_->result();
    model_->setFlows(r ? r->flows : std::vector<apa::FlowSummary>{});
    count_->setText(QString("%1 flows").arg(model_->rowCount()));
    details_->clear();
}

void FlowsPage::showLiveFlows(std::vector<apa::FlowSummary> flows) {
    model_->setFlows(std::move(flows));
    count_->setText(QString("%1 active flows (live)").arg(model_->rowCount()));
}

void FlowsPage::updateDetails() {
    const auto rows = table_->selectionModel()->selectedRows();
    if (rows.isEmpty()) { details_->clear(); return; }
    const apa::FlowSummary* f = model_->flow(rows.first().row());
    if (!f) return;
    QString html = "<table cellspacing='4'>";
    auto row = [&](const QString& k, const QString& v) { html += QString("<tr><td style='color:%3'>%1</td><td><b>%2</b></td></tr>").arg(k, v.toHtmlEscaped(), currentTheme().text_muted.name()); };
    row("Flow", QString::number(f->id));
    row("Initiator", QString("%1:%2").arg(QString::fromStdString(f->initiator.toString())).arg(f->initiator_port));
    row("Responder", QString("%1:%2").arg(QString::fromStdString(f->responder.toString())).arg(f->responder_port));
    row("Transport / protocol", QString("%1 / %2").arg(apa::protocolName(f->transport), apa::protocolName(f->app_protocol)));
    row("Application", f->classification.known() ? QString("%1 [%2 - %3]").arg(QString::fromStdString(f->classification.application), apa::confidenceName(f->classification.confidence), QString::fromStdString(f->classification.evidence_detail)) : QString("unknown (%1)").arg(QString::fromStdString(f->classification.evidence_detail.empty() ? "no evidence" : f->classification.evidence_detail)));
    row("First / last seen", timestampLabel(f->first_seen) + "  -  " + timestampLabel(f->last_seen));
    row("Duration", QString::fromStdString(apa::formatDuration(f->durationSeconds())));
    row("Packets (out / in)", QString("%1 / %2").arg(f->packets_forward).arg(f->packets_reverse));
    row("Bytes (upload / download)", QString("%1 / %2").arg(formatBytesQ(f->bytes_forward), formatBytesQ(f->bytes_reverse)));
    row("Retained / excluded", QString("%1 / %2").arg(f->packets_retained).arg(f->packets_excluded));
    if (f->transport == apa::Protocol::Tcp) row("TCP state", QString("%1, %2 retransmissions, %3 out-of-order").arg(apa::tcpConnStateName(f->tcp_state)).arg(f->retransmissions).arg(f->out_of_order));
    if (!f->server_name.empty()) row("Server name", QString::fromStdString(f->server_name));
    if (!f->alpn.empty()) row("ALPN", QString::fromStdString(f->alpn));
    if (!f->tls_version.empty()) row("TLS version", QString::fromStdString(f->tls_version));
    if (!f->user_agent.empty()) row("User-Agent", QString::fromStdString(f->user_agent));
    if (!f->dns_query.empty()) row("DNS query", QString::fromStdString(f->dns_query));
    if (!f->http_summary.empty()) row("Request", QString::fromStdString(f->http_summary));
    html += "</table>";
    details_->setHtml(html);
}

// ---------------------------------------------------------------------------
// ApplicationsPage
// ---------------------------------------------------------------------------

ApplicationsPage::ApplicationsPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel("Application monitor", this);
    title->setObjectName("pageTitle");
    layout->addWidget(title);
    note_ = new QLabel("Applications are identified from TLS SNI, HTTP Host, DNS names and (inferred only) ports. Encrypted payloads are never decrypted.", this);
    note_->setObjectName("muted");
    note_->setWordWrap(true);
    layout->addWidget(note_);
    auto* splitter = new QSplitter(Qt::Horizontal, this);
    model_ = new ApplicationListModel(this);
    table_ = new QTableView(splitter);
    table_->setModel(model_);
    table_->setSortingEnabled(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setAlternatingRowColors(true);
    table_->verticalHeader()->setVisible(false);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setColumnWidth(ApplicationListModel::Name, 170);
    table_->setColumnWidth(ApplicationListModel::Category, 170);
    chart_ = new QChart();
    chart_->setTitle("Traffic by application (bytes)");
    splitter->addWidget(table_);
    splitter->addWidget(makeChartView(chart_, splitter));
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);
}

void ApplicationsPage::showResult() {
    auto r = ctx_->result();
    model_->setResult(r);
    chart_->removeAllSeries();
    for (QAbstractAxis* axis : chart_->axes()) chart_->removeAxis(axis);
    if (!r) return;
    auto apps = apa::sortedApplications(r->stats);
    auto* set = new QBarSet("bytes");
    set->setColor(currentTheme().series[0]);
    QStringList categories;
    double maxv = 1;
    for (std::size_t i = 0; i < apps.size() && i < 12; ++i) {
        const double kib = static_cast<double>(apps[i]->bytes) / 1024.0;
        *set << kib;
        categories.prepend(QString::fromStdString(apps[i]->name.empty() ? "unknown" : apps[i]->name));
        maxv = std::max(maxv, kib);
    }
    // QHorizontalBarSeries draws the first value at the bottom: reverse to keep the largest on top.
    auto* reversed = new QBarSet("KiB");
    reversed->setColor(currentTheme().series[0]);
    for (int i = set->count() - 1; i >= 0; --i) *reversed << set->at(i);
    delete set;
    auto* series = new QHorizontalBarSeries();
    series->append(reversed);
    chart_->addSeries(series);
    auto* ay = new QBarCategoryAxis();
    ay->append(categories);
    auto* ax = new QValueAxis();
    ax->setRange(0, maxv * 1.1);
    ax->setLabelFormat("%.0f KiB");
    chart_->addAxis(ay, Qt::AlignLeft);
    chart_->addAxis(ax, Qt::AlignBottom);
    series->attachAxis(ay);
    series->attachAxis(ax);
    chart_->legend()->setVisible(false);
    styleChart(chart_);
}

}  // namespace gui
