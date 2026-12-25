// SPDX-License-Identifier: MIT
// The pages of the main window. Every value displayed comes from AnalysisResult
// / live snapshots produced by the analysis engine.
#pragma once

#include <QChart>
#include <QChartView>
#include <QCheckBox>
#include <QComboBox>
#include <QDoubleSpinBox>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableView>
#include <QTableWidget>
#include <QTextEdit>
#include <QWidget>
#include <memory>

#include "apa/capture/live_capture.hpp"
#include "app_context.hpp"
#include "models.hpp"
#include "packet_inspector.hpp"

namespace gui {

QFrame* makeCard(const QString& title, QLabel*& value_label, QWidget* parent = nullptr);
QChartView* makeChartView(QChart* chart, QWidget* parent = nullptr);
void styleChart(QChart* chart);

class DashboardPage : public QWidget {
    Q_OBJECT
public:
    explicit DashboardPage(AppContext* ctx, QWidget* parent = nullptr);
    void showResult();
    void showProgress(const apa::CaptureStatistics& stats, const apa::ProgressInfo& progress);
    void showLiveCapture(const apa::LiveStats& stats, const QString& interface_name);
    void showIdle(const QString& message);

private:
    void render(const apa::CaptureStatistics& s, const QString& status, double elapsed_processing, bool filtering, uint64_t output_packets);
    AppContext* ctx_;
    QLabel* status_;
    QLabel *packets_, *traffic_, *flows_, *apps_, *ips_, *duration_, *pps_, *throughput_, *filtered_, *warnings_;
    QChart* protocol_chart_;
    QChart* timeline_chart_;
    QLabel* file_info_;
};

class PacketsPage : public QWidget {
    Q_OBJECT
public:
    explicit PacketsPage(AppContext* ctx, QWidget* parent = nullptr);
    void showResult();
    void selectPacket(uint64_t packet_index);
    void focusOnFlow(uint64_t flow_id);

private:
    void onSelectionChanged();
    AppContext* ctx_;
    PacketListModel* model_;
    QTableView* table_;
    QLineEdit* search_;
    QLabel* count_;
    PacketInspector* inspector_;
};

class FlowsPage : public QWidget {
    Q_OBJECT
public:
    explicit FlowsPage(AppContext* ctx, QWidget* parent = nullptr);
    void showResult();
    void showLiveFlows(std::vector<apa::FlowSummary> flows);
signals:
    void showPacketsOfFlow(uint64_t flow_id);

private:
    void updateDetails();
    AppContext* ctx_;
    FlowListModel* model_;
    QTableView* table_;
    QLineEdit* search_;
    QComboBox* scope_;
    QLabel* count_;
    QTextEdit* details_;
};

class ApplicationsPage : public QWidget {
    Q_OBJECT
public:
    explicit ApplicationsPage(AppContext* ctx, QWidget* parent = nullptr);
    void showResult();

private:
    AppContext* ctx_;
    ApplicationListModel* model_;
    QTableView* table_;
    QChart* chart_;
    QLabel* note_;
};

class AnalyticsPage : public QWidget {
    Q_OBJECT
public:
    explicit AnalyticsPage(AppContext* ctx, QWidget* parent = nullptr);
    void showResult();

private:
    AppContext* ctx_;
    QChart *traffic_, *bandwidth_, *protocols_, *apps_, *top_src_, *top_dst_, *sizes_, *filtered_;
};

class RulesPage : public QWidget {
    Q_OBJECT
public:
    explicit RulesPage(AppContext* ctx, QWidget* parent = nullptr);
    void refresh();
    void showResult();
signals:
    void rulesEdited();
    void requestReanalysis();

private:
    void addRule();
    void editRule();
    void removeRule();
    void toggleRule();
    void loadRules();
    void saveRules();
    void testRules();
    bool editRuleDialog(apa::Rule& rule, bool is_new);
    AppContext* ctx_;
    QTableWidget* table_;
    QComboBox* default_action_;
    QLabel* summary_;
    QTableWidget* stats_;
};

class SettingsPage : public QWidget {
    Q_OBJECT
public:
    explicit SettingsPage(AppContext* ctx, QWidget* parent = nullptr);
    void refreshInterfaces();
signals:
    void themeChanged(const QString& theme);
    void signaturesReloaded();

private:
    void apply();
    AppContext* ctx_;
    QComboBox* interface_;
    QLineEdit* bpf_;
    QDoubleSpinBox* duration_;
    QSpinBox* packet_limit_;
    QCheckBox* promiscuous_;
    QLineEdit* capture_dir_;
    QSpinBox* threads_;
    QSpinBox* max_packets_;
    QSpinBox* max_flows_;
    QCheckBox* checksums_;
    QComboBox* filter_mode_;
    QComboBox* theme_;
    QLineEdit* export_dir_;
    QLineEdit* signatures_path_;
    QLabel* signatures_info_;
    QTableWidget* signatures_table_;
    QLabel* capture_status_;
};

}  // namespace gui
