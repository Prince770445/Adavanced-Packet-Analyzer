// SPDX-License-Identifier: MIT
#include <QBarCategoryAxis>
#include <QBarSeries>
#include <QBarSet>
#include <QGridLayout>
#include <QLineSeries>
#include <QPieSeries>
#include <QPieSlice>
#include <QScrollArea>
#include <QStackedBarSeries>
#include <QValueAxis>
#include <QVBoxLayout>
#include <algorithm>

#include "apa/reporting/report.hpp"
#include "pages.hpp"
#include "theme.hpp"

namespace gui {

namespace {

void clearChart(QChart* c) {
    c->removeAllSeries();
    for (QAbstractAxis* axis : c->axes()) c->removeAxis(axis);
}

void lineChart(QChart* chart, const std::vector<apa::TimeBucket>& timeline, double bucket_seconds, bool bytes, const QString& unit) {
    clearChart(chart);
    auto* series = new QLineSeries();
    series->setColor(currentTheme().series[bytes ? 1 : 0]);
    const std::size_t n = timeline.size();
    const std::size_t step = std::max<std::size_t>(1, n / 2000);
    double maxv = 1;
    for (std::size_t k = 0; k < n; k += step) {
        double v = 0;
        for (std::size_t j = k; j < std::min(n, k + step); ++j) v = std::max(v, static_cast<double>(bytes ? timeline[j].bytes : timeline[j].packets));
        if (bytes) v = v * 8.0 / 1e6 / bucket_seconds;  // Mbit/s
        else v = v / bucket_seconds;                      // packets/s
        series->append(timeline[k].start_seconds, v);
        maxv = std::max(maxv, v);
    }
    if (n == 1) series->append(bucket_seconds, series->at(0).y());
    chart->addSeries(series);
    auto* ax = new QValueAxis();
    ax->setTitleText("seconds since first packet");
    ax->setLabelFormat("%.1f");
    auto* ay = new QValueAxis();
    ay->setTitleText(unit);
    ay->setRange(0, maxv * 1.1);
    chart->addAxis(ax, Qt::AlignBottom);
    chart->addAxis(ay, Qt::AlignLeft);
    series->attachAxis(ax);
    series->attachAxis(ay);
    chart->legend()->setVisible(false);
    styleChart(chart);
}

void barChart(QChart* chart, const QStringList& categories, const QList<double>& values, const QString& label, int color_index) {
    clearChart(chart);
    auto* set = new QBarSet(label);
    set->setColor(currentTheme().series[color_index % currentTheme().series.size()]);
    double maxv = 1;
    for (double v : values) { *set << v; maxv = std::max(maxv, v); }
    auto* series = new QBarSeries();
    series->append(set);
    chart->addSeries(series);
    auto* ax = new QBarCategoryAxis();
    ax->append(categories);
    ax->setLabelsAngle(categories.size() > 6 ? -45 : 0);
    auto* ay = new QValueAxis();
    ay->setRange(0, maxv * 1.1);
    ay->setLabelFormat("%d");
    chart->addAxis(ax, Qt::AlignBottom);
    chart->addAxis(ay, Qt::AlignLeft);
    series->attachAxis(ax);
    series->attachAxis(ay);
    chart->legend()->setVisible(false);
    styleChart(chart);
}

void pieChart(QChart* chart, const std::vector<std::pair<QString, double>>& rows) {
    clearChart(chart);
    auto* pie = new QPieSeries();
    for (const auto& [name, v] : rows) pie->append(name, v);
    int i = 0;
    for (QPieSlice* slice : pie->slices()) {
        slice->setBrush(currentTheme().series[i++ % currentTheme().series.size()]);
        slice->setLabelColor(currentTheme().text);
    }
    pie->setHoleSize(0.3);
    chart->addSeries(pie);
    chart->legend()->setAlignment(Qt::AlignRight);
    styleChart(chart);
}

}  // namespace

AnalyticsPage::AnalyticsPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* outer = new QVBoxLayout(this);
    auto* title = new QLabel("Traffic analytics", this);
    title->setObjectName("pageTitle");
    outer->addWidget(title);
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* content = new QWidget(scroll);
    auto* grid = new QGridLayout(content);
    grid->setSpacing(12);
    auto make = [&](const QString& t, int row, int col) {
        auto* c = new QChart();
        c->setTitle(t);
        auto* v = makeChartView(c, content);
        v->setMinimumHeight(260);
        grid->addWidget(v, row, col);
        return c;
    };
    traffic_ = make("Traffic over time (packets/s)", 0, 0);
    bandwidth_ = make("Bandwidth usage (Mbit/s)", 0, 1);
    protocols_ = make("Protocol distribution (packets)", 1, 0);
    apps_ = make("Application distribution (bytes)", 1, 1);
    top_src_ = make("Top source addresses (bytes sent)", 2, 0);
    top_dst_ = make("Top destination addresses (bytes received)", 2, 1);
    sizes_ = make("Packet size distribution", 3, 0);
    filtered_ = make("Filtered vs retained traffic", 3, 1);
    scroll->setWidget(content);
    outer->addWidget(scroll, 1);
}

void AnalyticsPage::showResult() {
    auto r = ctx_->result();
    for (QChart* c : {traffic_, bandwidth_, protocols_, apps_, top_src_, top_dst_, sizes_, filtered_}) clearChart(c);
    if (!r) return;
    const auto& s = r->stats;
    lineChart(traffic_, s.timeline, s.timeline_bucket_seconds, false, "packets/s");
    lineChart(bandwidth_, s.timeline, s.timeline_bucket_seconds, true, "Mbit/s");

    std::vector<std::pair<apa::Protocol, apa::Counter>> prot(s.app_protocols.begin(), s.app_protocols.end());
    std::sort(prot.begin(), prot.end(), [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
    std::vector<std::pair<QString, double>> rows;
    for (std::size_t i = 0; i < prot.size() && i < 9; ++i) rows.emplace_back(QString("%1 (%2)").arg(apa::protocolName(prot[i].first)).arg(prot[i].second.packets), static_cast<double>(prot[i].second.packets));
    pieChart(protocols_, rows);

    rows.clear();
    auto apps = apa::sortedApplications(s);
    for (std::size_t i = 0; i < apps.size() && i < 9; ++i) rows.emplace_back(QString::fromStdString(apps[i]->name.empty() ? "unknown" : apps[i]->name) + " (" + formatBytesQ(apps[i]->bytes) + ")", static_cast<double>(apps[i]->bytes));
    pieChart(apps_, rows);

    QStringList cats;
    QList<double> vals;
    for (const auto& [ip, e] : apa::topEndpoints(s, true, 8)) { cats << QString::fromStdString(ip.toString()); vals << static_cast<double>(e.bytes_sent) / 1024.0; }
    barChart(top_src_, cats, vals, "KiB sent", 0);
    cats.clear(); vals.clear();
    for (const auto& [ip, e] : apa::topEndpoints(s, false, 8)) { cats << QString::fromStdString(ip.toString()); vals << static_cast<double>(e.bytes_received) / 1024.0; }
    barChart(top_dst_, cats, vals, "KiB received", 1);
    cats.clear(); vals.clear();
    for (std::size_t i = 0; i < s.size_histogram.size(); ++i) { cats << apa::CaptureStatistics::sizeBucketLabel(i); vals << static_cast<double>(s.size_histogram[i]); }
    barChart(sizes_, cats, vals, "packets", 2);

    clearChart(filtered_);
    auto* retained = new QBarSet("retained");
    retained->setColor(currentTheme().success);
    auto* excluded = new QBarSet("excluded");
    excluded->setColor(currentTheme().danger);
    *retained << static_cast<double>(s.retained_packets) << static_cast<double>(s.retained_bytes) / 1024.0;
    *excluded << static_cast<double>(s.excluded_packets) << static_cast<double>(s.excluded_bytes) / 1024.0;
    auto* stacked = new QStackedBarSeries();
    stacked->append(retained);
    stacked->append(excluded);
    filtered_->addSeries(stacked);
    auto* ax = new QBarCategoryAxis();
    ax->append({"packets", "KiB"});
    auto* ay = new QValueAxis();
    ay->setRange(0, std::max(1.0, std::max(static_cast<double>(s.packets), static_cast<double>(s.bytes) / 1024.0)) * 1.1);
    ay->setLabelFormat("%d");
    filtered_->addAxis(ax, Qt::AlignBottom);
    filtered_->addAxis(ay, Qt::AlignLeft);
    stacked->attachAxis(ax);
    stacked->attachAxis(ay);
    styleChart(filtered_);
}

}  // namespace gui
