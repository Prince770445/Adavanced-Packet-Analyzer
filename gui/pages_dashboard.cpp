// SPDX-License-Identifier: MIT
#include <QBarCategoryAxis>
#include <QBarSeries>
#include <QBarSet>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLineSeries>
#include <QPieSeries>
#include <QPieSlice>
#include <QValueAxis>
#include <QVBoxLayout>
#include <algorithm>

#include "apa/reporting/report.hpp"
#include "pages.hpp"
#include "theme.hpp"

namespace gui {

QFrame* makeCard(const QString& title, QLabel*& value_label, QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setObjectName("card");
    auto* l = new QVBoxLayout(card);
    l->setContentsMargins(14, 10, 14, 10);
    auto* t = new QLabel(title, card);
    t->setObjectName("cardTitle");
    value_label = new QLabel("-", card);
    value_label->setObjectName("cardValue");
    l->addWidget(t);
    l->addWidget(value_label);
    return card;
}

void styleChart(QChart* chart) {
    const ThemeColors& c = currentTheme();
    chart->setBackgroundBrush(QBrush(c.chart_bg));
    chart->setBackgroundRoundness(8);
    chart->setTitleBrush(QBrush(c.text));
    chart->legend()->setLabelColor(c.text);
    chart->setMargins(QMargins(8, 8, 8, 8));
    chart->setAnimationOptions(QChart::NoAnimation);
    for (QAbstractAxis* axis : chart->axes()) {
        axis->setLabelsColor(c.text_muted);
        axis->setGridLineColor(c.border);
        axis->setLinePenColor(c.border);
        axis->setTitleBrush(QBrush(c.text_muted));
    }
}

QChartView* makeChartView(QChart* chart, QWidget* parent) {
    auto* view = new QChartView(chart, parent);
    view->setRenderHint(QPainter::Antialiasing);
    view->setMinimumHeight(220);
    return view;
}

DashboardPage::DashboardPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel("Dashboard", this);
    title->setObjectName("pageTitle");
    layout->addWidget(title);
    status_ = new QLabel("Open a capture file (File > Open) or start a live capture to begin.", this);
    status_->setObjectName("muted");
    status_->setWordWrap(true);
    layout->addWidget(status_);
    file_info_ = new QLabel(this);
    file_info_->setObjectName("muted");
    file_info_->setWordWrap(true);
    layout->addWidget(file_info_);

    auto* grid = new QGridLayout();
    grid->setSpacing(10);
    QLabel* labels[10];
    const char* titles[10] = {"Total packets", "Total traffic", "Flows (active / total)", "Detected applications", "Unique IP addresses", "Capture duration", "Packets per second", "Throughput", "Filtered (retained / excluded)", "Parser warnings"};
    for (int i = 0; i < 10; ++i) grid->addWidget(makeCard(titles[i], labels[i], this), i / 5, i % 5);
    packets_ = labels[0]; traffic_ = labels[1]; flows_ = labels[2]; apps_ = labels[3]; ips_ = labels[4];
    duration_ = labels[5]; pps_ = labels[6]; throughput_ = labels[7]; filtered_ = labels[8]; warnings_ = labels[9];
    layout->addLayout(grid);

    auto* charts = new QHBoxLayout();
    protocol_chart_ = new QChart();
    protocol_chart_->setTitle("Protocol distribution (packets)");
    timeline_chart_ = new QChart();
    timeline_chart_->setTitle("Packets per second over the capture");
    charts->addWidget(makeChartView(protocol_chart_, this), 2);
    charts->addWidget(makeChartView(timeline_chart_, this), 3);
    layout->addLayout(charts, 1);
}

void DashboardPage::showIdle(const QString& message) {
    status_->setText(message);
    for (QLabel* l : {packets_, traffic_, flows_, apps_, ips_, duration_, pps_, throughput_, filtered_, warnings_}) l->setText("-");
    file_info_->clear();
    protocol_chart_->removeAllSeries();
    timeline_chart_->removeAllSeries();
}

void DashboardPage::showResult() {
    auto r = ctx_->result();
    if (!r) { showIdle("No analysis loaded."); return; }
    QString status = QString("Analysis of %1 completed in %2 s using %3 worker thread(s)%4.")
                         .arg(ctx_->currentFile()).arg(r->elapsed_seconds, 0, 'f', 3).arg(r->threads_used).arg(r->two_pass ? " (two-pass filtering)" : "");
    if (r->cancelled) status += " CANCELLED - results are partial.";
    for (const auto& w : r->warnings) status += "\nWarning: " + QString::fromStdString(w);
    file_info_->setText(QString("Format: %1%2, link type %3, %4, snaplen %5")
                            .arg(apa::captureFormatName(r->file_info.format), r->file_info.nanosecond_resolution ? " (ns)" : "", apa::linkTypeName(r->file_info.link_type), formatBytesQ(r->file_info.file_size))
                            .arg(r->file_info.snaplen));
    render(r->stats, status, r->elapsed_seconds, !r->filter_stats.per_rule.empty() || !r->output_path.empty(), r->output_packets);
}

void DashboardPage::showProgress(const apa::CaptureStatistics& stats, const apa::ProgressInfo& p) {
    QString status = QString("Analysing... pass %1/%2, %3 packets, %4 active flows").arg(p.pass).arg(p.passes).arg(p.packets).arg(p.flows_active);
    if (p.total_bytes) status += QString(" (%1 %)").arg(100.0 * static_cast<double>(p.bytes_consumed) / static_cast<double>(p.total_bytes), 0, 'f', 1);
    render(stats, status, p.elapsed_seconds, p.excluded > 0, 0);
}

void DashboardPage::showLiveCapture(const apa::LiveStats& stats, const QString& interface_name) {
    status_->setText(QString("Live capture on %1: %2 packets, %3, %4 dropped by the driver, %5%6")
                         .arg(interface_name).arg(stats.packets).arg(formatBytesQ(stats.bytes)).arg(stats.dropped)
                         .arg(QString::fromStdString(apa::formatDuration(stats.elapsed_seconds))).arg(stats.paused ? " (paused)" : ""));
    packets_->setText(QString::number(stats.packets));
    traffic_->setText(formatBytesQ(stats.bytes));
    duration_->setText(QString::fromStdString(apa::formatDuration(stats.elapsed_seconds)));
    pps_->setText(QString::number(stats.elapsed_seconds > 0 ? static_cast<double>(stats.packets) / stats.elapsed_seconds : 0.0, 'f', 1));
    throughput_->setText(QString::fromStdString(apa::formatRate(stats.elapsed_seconds > 0 ? static_cast<double>(stats.bytes) / stats.elapsed_seconds : 0.0)));
    for (QLabel* l : {flows_, apps_, ips_, filtered_, warnings_}) l->setText("after capture");
}

void DashboardPage::render(const apa::CaptureStatistics& s, const QString& status, double elapsed, bool filtering, uint64_t output_packets) {
    (void)elapsed;
    status_->setText(status);
    packets_->setText(QString::number(s.packets));
    traffic_->setText(formatBytesQ(s.bytes));
    flows_->setText(QString("%1 / %2").arg(s.flows_active).arg(s.flows_created));
    std::size_t identified = s.applications.size();
    if (s.applications.count("")) --identified;
    apps_->setText(QString::number(identified));
    ips_->setText(QString::number(s.uniqueAddresses()));
    duration_->setText(QString::fromStdString(apa::formatDuration(s.durationSeconds())));
    pps_->setText(QString::number(s.packetsPerSecond(), 'f', 1));
    throughput_->setText(QString::fromStdString(apa::formatRate(s.bytesPerSecond())));
    filtered_->setText(filtering ? QString("%1 / %2").arg(s.retained_packets).arg(s.excluded_packets) + (output_packets ? QString(" (%1 written)").arg(output_packets) : QString()) : "no rules");
    warnings_->setText(QString::number(s.packets_with_warnings));

    // Protocol pie (highest identified protocol per packet)
    protocol_chart_->removeAllSeries();
    auto* pie = new QPieSeries();
    std::vector<std::pair<apa::Protocol, apa::Counter>> rows(s.app_protocols.begin(), s.app_protocols.end());
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
    uint64_t other = 0;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i < 8) pie->append(QString("%1 (%2)").arg(apa::protocolName(rows[i].first)).arg(rows[i].second.packets), static_cast<double>(rows[i].second.packets));
        else other += rows[i].second.packets;
    }
    if (other) pie->append(QString("other (%1)").arg(other), static_cast<double>(other));
    const auto& palette = currentTheme().series;
    int i = 0;
    for (QPieSlice* slice : pie->slices()) {
        slice->setBrush(palette[i++ % palette.size()]);
        slice->setLabelColor(currentTheme().text);
    }
    pie->setLabelsVisible(false);
    pie->setHoleSize(0.35);
    protocol_chart_->addSeries(pie);
    protocol_chart_->legend()->setAlignment(Qt::AlignRight);
    styleChart(protocol_chart_);

    // Timeline
    timeline_chart_->removeAllSeries();
    for (QAbstractAxis* axis : timeline_chart_->axes()) timeline_chart_->removeAxis(axis);
    auto* line = new QLineSeries();
    line->setName("packets");
    line->setColor(palette[0]);
    auto* excluded = new QLineSeries();
    excluded->setName("excluded");
    excluded->setColor(currentTheme().danger);
    const std::size_t n = s.timeline.size();
    const std::size_t step = std::max<std::size_t>(1, n / 2000);
    double maxv = 1;
    for (std::size_t k = 0; k < n; k += step) {
        uint64_t v = 0, e = 0;
        for (std::size_t j = k; j < std::min(n, k + step); ++j) { v = std::max(v, s.timeline[j].packets); e = std::max(e, s.timeline[j].excluded_packets); }
        const double x = s.timeline[k].start_seconds;
        line->append(x, static_cast<double>(v));
        excluded->append(x, static_cast<double>(e));
        maxv = std::max(maxv, static_cast<double>(v));
    }
    if (n == 1) {  // a single bucket: draw a short flat segment so the value is visible
        line->append(s.timeline_bucket_seconds, line->at(0).y());
        excluded->append(s.timeline_bucket_seconds, excluded->at(0).y());
    }
    timeline_chart_->setTitle(QString("Packets per %1 over the capture").arg(s.timeline_bucket_seconds >= 1.0 ? QString("%1 s").arg(s.timeline_bucket_seconds) : QString("%1 ms").arg(s.timeline_bucket_seconds * 1000)));
    timeline_chart_->addSeries(line);
    if (filtering) timeline_chart_->addSeries(excluded);
    auto* ax = new QValueAxis();
    ax->setTitleText("seconds since first packet");
    ax->setLabelFormat("%.1f");
    auto* ay = new QValueAxis();
    ay->setLabelFormat("%d");
    ay->setRange(0, maxv * 1.1);
    timeline_chart_->addAxis(ax, Qt::AlignBottom);
    timeline_chart_->addAxis(ay, Qt::AlignLeft);
    line->attachAxis(ax);
    line->attachAxis(ay);
    if (filtering) { excluded->attachAxis(ax); excluded->attachAxis(ay); }
    styleChart(timeline_chart_);
}

}  // namespace gui
