// SPDX-License-Identifier: MIT
#pragma once

#include <QLabel>
#include <QListWidget>
#include <QMainWindow>
#include <QProgressBar>
#include <QStackedWidget>
#include <QTimer>
#include <memory>

#include "analysis_worker.hpp"
#include "apa/capture/live_capture.hpp"
#include "app_context.hpp"
#include "pages.hpp"

namespace gui {

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(AppContext* ctx, QWidget* parent = nullptr);
    ~MainWindow() override;
    void openFile(const QString& path);
    // Automated smoke test: analyses `capture`, renders every page to PNG files in
    // `output_dir`, exercises the export paths and exits (0 = success).
    void runSelfTest(const QString& capture, const QString& output_dir);

protected:
    void closeEvent(QCloseEvent* event) override;
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;

private:
    void buildMenus();
    void startAnalysis(const QString& input, const QString& output);
    void cancelAnalysis();
    void onAnalysisFinished(std::shared_ptr<const apa::AnalysisResult> result);
    void onAnalysisFailed(const QString& message);
    void onProgress(const apa::ProgressInfo& info);
    void pollLive();
    void exportFilteredPcap();
    void exportReport(const QString& kind);
    void startLiveCapture();
    void pauseLiveCapture();
    void stopLiveCapture();
    void updateRecentMenu();
    void updateActions();
    bool confirmOverwrite(const QString& path);
    QString chooseSavePath(const QString& title, const QString& suggested, const QString& filter);

    AppContext* ctx_;
    QListWidget* nav_;
    QStackedWidget* pages_;
    DashboardPage* dashboard_;
    PacketsPage* packets_;
    FlowsPage* flows_;
    ApplicationsPage* apps_;
    AnalyticsPage* analytics_;
    RulesPage* rules_;
    SettingsPage* settings_;
    QProgressBar* progress_;
    QLabel* status_label_;
    QMenu* recent_menu_ = nullptr;
    QAction *act_open_, *act_close_, *act_cancel_, *act_reanalyze_, *act_export_pcap_, *act_export_json_, *act_export_csv_, *act_export_html_, *act_live_start_, *act_live_pause_, *act_live_stop_;
    std::unique_ptr<AnalysisWorker> worker_;
    QTimer* live_timer_;
    QString pending_input_;
    QString pending_output_;
    std::shared_ptr<apa::PcapLibrary> pcap_lib_;
    std::unique_ptr<apa::LiveCapture> capture_;
    QString capture_file_;
    bool rules_dirty_ = false;
    QString selftest_dir_;
    void finishSelfTest();
};

}  // namespace gui
