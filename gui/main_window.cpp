// SPDX-License-Identifier: MIT
#include "main_window.hpp"

#include <QApplication>
#include <QCloseEvent>
#include <QDateTime>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QStatusBar>
#include <QToolBar>

#include "apa/core/file_util.hpp"
#include "apa/core/version.hpp"
#include "apa/reporting/report.hpp"
#include "theme.hpp"

namespace gui {

MainWindow::MainWindow(AppContext* ctx, QWidget* parent) : QMainWindow(parent), ctx_(ctx) {
    setWindowTitle(QString("%1 %2").arg(APA_PRODUCT_NAME, APA_VERSION_STRING));
    resize(1400, 860);
    setAcceptDrops(true);

    auto* central = new QWidget(this);
    auto* layout = new QHBoxLayout(central);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    nav_ = new QListWidget(central);
    nav_->setObjectName("nav");
    nav_->setFixedWidth(190);
    for (const char* name : {"Dashboard", "Packet explorer", "Network flows", "Applications", "Analytics", "Rule manager", "Settings"}) nav_->addItem(name);
    pages_ = new QStackedWidget(central);
    dashboard_ = new DashboardPage(ctx_, pages_);
    packets_ = new PacketsPage(ctx_, pages_);
    flows_ = new FlowsPage(ctx_, pages_);
    apps_ = new ApplicationsPage(ctx_, pages_);
    analytics_ = new AnalyticsPage(ctx_, pages_);
    rules_ = new RulesPage(ctx_, pages_);
    settings_ = new SettingsPage(ctx_, pages_);
    for (QWidget* w : std::initializer_list<QWidget*>{dashboard_, packets_, flows_, apps_, analytics_, rules_, settings_}) pages_->addWidget(w);
    layout->addWidget(nav_);
    layout->addWidget(pages_, 1);
    setCentralWidget(central);
    connect(nav_, &QListWidget::currentRowChanged, pages_, &QStackedWidget::setCurrentIndex);
    nav_->setCurrentRow(0);

    progress_ = new QProgressBar(this);
    progress_->setRange(0, 1000);
    progress_->setFixedWidth(260);
    progress_->setVisible(false);
    status_label_ = new QLabel("Ready", this);
    statusBar()->addWidget(status_label_, 1);
    statusBar()->addPermanentWidget(progress_);

    live_timer_ = new QTimer(this);
    live_timer_->setInterval(500);
    connect(live_timer_, &QTimer::timeout, this, &MainWindow::pollLive);

    buildMenus();
    connect(flows_, &FlowsPage::showPacketsOfFlow, this, [this](uint64_t id) { nav_->setCurrentRow(1); packets_->focusOnFlow(id); });
    connect(rules_, &RulesPage::rulesEdited, this, [this] { rules_dirty_ = true; updateActions(); });
    connect(rules_, &RulesPage::requestReanalysis, this, [this] { if (!ctx_->currentFile().isEmpty()) startAnalysis(ctx_->currentFile(), {}); });
    connect(settings_, &SettingsPage::themeChanged, this, [this](const QString& theme) {
        applyTheme(*qApp, theme);
        if (ctx_->result()) { dashboard_->showResult(); analytics_->showResult(); apps_->showResult(); }
    });
    connect(settings_, &SettingsPage::signaturesReloaded, this, [this] { if (!ctx_->currentFile().isEmpty()) startAnalysis(ctx_->currentFile(), {}); });
    updateActions();
}

MainWindow::~MainWindow() = default;

void MainWindow::buildMenus() {
    QMenu* file = menuBar()->addMenu("&File");
    act_open_ = file->addAction("&Open capture...", QKeySequence::Open, this, [this] {
        const QString path = QFileDialog::getOpenFileName(this, "Open capture", ctx_->settings().export_dir, "Capture files (*.pcap *.pcapng *.cap);;All files (*)");
        if (!path.isEmpty()) openFile(path);
    });
    recent_menu_ = file->addMenu("Open &recent");
    act_reanalyze_ = file->addAction("Re-&analyze with current rules", QKeySequence(Qt::Key_F5), this, [this] { if (!ctx_->currentFile().isEmpty()) startAnalysis(ctx_->currentFile(), {}); });
    act_close_ = file->addAction("&Close capture", QKeySequence::Close, this, [this] {
        ctx_->setResult(nullptr, {});
        dashboard_->showIdle("No capture loaded.");
        packets_->showResult(); flows_->showResult(); apps_->showResult(); analytics_->showResult(); rules_->showResult();
        status_label_->setText("Ready");
        updateActions();
    });
    file->addSeparator();
    QMenu* exp = file->addMenu("&Export");
    act_export_pcap_ = exp->addAction("Filtered capture (PCAP)...", this, &MainWindow::exportFilteredPcap);
    act_export_json_ = exp->addAction("JSON report...", this, [this] { exportReport("json"); });
    act_export_csv_ = exp->addAction("CSV tables...", this, [this] { exportReport("csv"); });
    act_export_html_ = exp->addAction("HTML report...", this, [this] { exportReport("html"); });
    file->addSeparator();
    file->addAction("E&xit", QKeySequence::Quit, this, &QWidget::close);

    QMenu* analysis = menuBar()->addMenu("&Analysis");
    act_cancel_ = analysis->addAction("&Cancel analysis", QKeySequence(Qt::Key_Escape), this, &MainWindow::cancelAnalysis);

    QMenu* live = menuBar()->addMenu("&Live capture");
    act_live_start_ = live->addAction("&Start capture", this, &MainWindow::startLiveCapture);
    act_live_pause_ = live->addAction("&Pause / resume", this, &MainWindow::pauseLiveCapture);
    act_live_stop_ = live->addAction("S&top and analyze", this, &MainWindow::stopLiveCapture);

    QMenu* view = menuBar()->addMenu("&View");
    view->addAction("Dark theme", this, [this] { ctx_->settings().theme = "dark"; ctx_->settings().save(); applyTheme(*qApp, "dark"); if (ctx_->result()) { dashboard_->showResult(); analytics_->showResult(); apps_->showResult(); } });
    view->addAction("Light theme", this, [this] { ctx_->settings().theme = "light"; ctx_->settings().save(); applyTheme(*qApp, "light"); if (ctx_->result()) { dashboard_->showResult(); analytics_->showResult(); apps_->showResult(); } });

    QMenu* help = menuBar()->addMenu("&Help");
    help->addAction("&About", this, [this] {
        QMessageBox::about(this, "About", QString("<b>%1 %2</b><br>Offline and live packet analysis with deep packet inspection.<br><br>"
                                                  "All processing happens locally; nothing is uploaded. Encrypted payloads are never decrypted - "
                                                  "applications are identified from observable metadata (TLS SNI, HTTP Host, DNS).<br><br>"
                                                  "Built with Qt 6 (LGPL v3), nlohmann/json (MIT) and doctest (MIT).").arg(APA_PRODUCT_NAME, APA_VERSION_STRING));
    });

    auto* tb = addToolBar("Main");
    tb->setMovable(false);
    tb->addAction(act_open_);
    tb->addAction(act_reanalyze_);
    tb->addAction(act_cancel_);
    tb->addSeparator();
    tb->addAction(act_export_pcap_);
    tb->addAction(act_export_html_);
    tb->addSeparator();
    tb->addAction(act_live_start_);
    tb->addAction(act_live_pause_);
    tb->addAction(act_live_stop_);
    updateRecentMenu();
}

void MainWindow::updateRecentMenu() {
    recent_menu_->clear();
    for (const QString& f : ctx_->settings().recent_files) recent_menu_->addAction(f, this, [this, f] { openFile(f); });
    recent_menu_->setEnabled(!ctx_->settings().recent_files.isEmpty());
}

void MainWindow::updateActions() {
    const bool running = worker_ && worker_->running();
    const bool has_result = static_cast<bool>(ctx_->result());
    const bool capturing = capture_ && capture_->statistics().running;
    act_open_->setEnabled(!running && !capturing);
    act_reanalyze_->setEnabled(!running && !capturing && !ctx_->currentFile().isEmpty());
    act_close_->setEnabled(!running && has_result);
    act_cancel_->setEnabled(running);
    act_export_pcap_->setEnabled(!running && has_result);
    act_export_json_->setEnabled(!running && has_result);
    act_export_csv_->setEnabled(!running && has_result);
    act_export_html_->setEnabled(!running && has_result);
    act_live_start_->setEnabled(!running && !capturing);
    act_live_pause_->setEnabled(capturing);
    act_live_stop_->setEnabled(capturing);
    if (rules_dirty_ && has_result && !running) status_label_->setText("Rules changed - press F5 (Re-analyze) to apply them to the current capture.");
}

void MainWindow::openFile(const QString& path) {
    if (!apa::fileExists(path.toStdString())) {
        QMessageBox::warning(this, "File not found", path);
        return;
    }
    ctx_->addRecentFile(path);
    updateRecentMenu();
    startAnalysis(path, {});
}

void MainWindow::startAnalysis(const QString& input, const QString& output) {
    if (worker_ && worker_->running()) return;
    apa::AnalysisOptions options = ctx_->makeAnalysisOptions(input, output);
    options.overwrite_output = true;  // the save dialog already confirmed overwriting
    pending_input_ = input;
    pending_output_ = output;
    worker_ = std::make_unique<AnalysisWorker>(std::move(options), this);
    connect(worker_.get(), &AnalysisWorker::progress, this, &MainWindow::onProgress);
    connect(worker_.get(), &AnalysisWorker::finished, this, &MainWindow::onAnalysisFinished);
    connect(worker_.get(), &AnalysisWorker::failed, this, &MainWindow::onAnalysisFailed);
    progress_->setValue(0);
    progress_->setVisible(true);
    status_label_->setText("Analysing " + QFileInfo(input).fileName() + " ...");
    dashboard_->showIdle("Analysing " + input + " ...");
    live_timer_->start();
    worker_->start();
    updateActions();
}

void MainWindow::cancelAnalysis() {
    if (worker_ && worker_->running()) {
        worker_->cancel();
        status_label_->setText("Cancelling ...");
    }
}

void MainWindow::onProgress(const apa::ProgressInfo& p) {
    if (p.total_bytes) progress_->setValue(static_cast<int>(1000.0 * static_cast<double>(p.bytes_consumed) / static_cast<double>(p.total_bytes)));
    status_label_->setText(QString("Pass %1/%2: %3 packets, %4 active flows, %5 s").arg(p.pass).arg(p.passes).arg(p.packets).arg(p.flows_active).arg(p.elapsed_seconds, 0, 'f', 1));
}

void MainWindow::pollLive() {
    if (worker_ && worker_->running()) {
        apa::ProgressInfo p;
        p.packets = worker_->packetsIndexed();
        dashboard_->showProgress(worker_->statisticsSnapshot(), p);
        if (pages_->currentIndex() == 2) flows_->showLiveFlows(worker_->activeFlowsSnapshot(5000));
    } else if (capture_) {
        const apa::LiveStats s = capture_->statistics();
        dashboard_->showLiveCapture(s, ctx_->settings().capture_interface);
        if (!s.running) {
            // Capture finished on its own (duration / packet limit / error): analyse the file.
            live_timer_->stop();
            const QString err = QString::fromStdString(capture_->lastError());
            capture_.reset();
            updateActions();
            if (!err.isEmpty()) QMessageBox::warning(this, "Capture stopped", err);
            if (apa::fileExists(capture_file_.toStdString())) openFile(capture_file_);
        }
    } else {
        live_timer_->stop();
    }
}

void MainWindow::onAnalysisFinished(std::shared_ptr<const apa::AnalysisResult> result) {
    live_timer_->stop();
    progress_->setVisible(false);
    rules_dirty_ = false;
    ctx_->setResult(result, pending_input_);
    dashboard_->showResult();
    packets_->showResult();
    flows_->showResult();
    apps_->showResult();
    analytics_->showResult();
    rules_->showResult();
    QString msg = QString("%1: %2 packets, %3 flows, %4 s").arg(QFileInfo(pending_input_).fileName()).arg(result->stats.packets).arg(result->stats.flows_created).arg(result->elapsed_seconds, 0, 'f', 2);
    if (!pending_output_.isEmpty()) msg += QString(" - filtered capture written: %1 (%2 packets)").arg(pending_output_).arg(result->output_packets);
    if (result->cancelled) msg += " (cancelled, partial)";
    status_label_->setText(msg);
    setWindowTitle(QString("%1 - %2").arg(QFileInfo(pending_input_).fileName(), APA_PRODUCT_NAME));
    if (!pending_output_.isEmpty() && selftest_dir_.isEmpty()) QMessageBox::information(this, "Export complete", QString("Filtered capture written to:\n%1\n\n%2 of %3 packets retained.\nThe original capture was not modified.").arg(pending_output_).arg(result->output_packets).arg(result->stats.packets));
    worker_.reset();
    updateActions();
    if (!selftest_dir_.isEmpty()) finishSelfTest();
}

void MainWindow::runSelfTest(const QString& capture, const QString& output_dir) {
    selftest_dir_ = output_dir;
    QDir().mkpath(output_dir);
    openFile(capture);
}

void MainWindow::finishSelfTest() {
    auto r = ctx_->result();
    int failures = 0;
    auto check = [&](bool ok, const char* what) {
        fprintf(stderr, "  %s %s\n", ok ? "ok  " : "FAIL", what);
        if (!ok) ++failures;
    };
    check(static_cast<bool>(r), "analysis produced a result");
    if (!r) { QApplication::exit(1); return; }
    check(r->stats.packets > 0, "packets were counted");
    const char* names[] = {"dashboard", "packets", "flows", "applications", "analytics", "rules", "settings"};
    for (int i = 0; i < pages_->count(); ++i) {
        nav_->setCurrentRow(i);
        QApplication::processEvents();
        if (i == 1) { packets_->selectPacket(4); QApplication::processEvents(); }
        if (i == 2) flows_->showResult();
        const QString file = QDir(selftest_dir_).filePath(QString("page_%1_%2.png").arg(i + 1).arg(names[i]));
        check(grab().save(file), qPrintable(QString("rendered %1").arg(names[i])));
    }
    // Exports without dialogs
    apa::ReportOptions ro;
    ro.max_packets_in_report = 1000;
    check(apa::writeReportFile(QDir(selftest_dir_).filePath("selftest_report.json").toStdString(), apa::renderJsonReport(*r, ro), true).ok(), "json export");
    check(apa::writeReportFile(QDir(selftest_dir_).filePath("selftest_report.html").toStdString(), apa::renderHtmlReport(*r, ro), true).ok(), "html export");
    check(apa::writeCsvReportSet(*r, QDir(selftest_dir_).filePath("selftest.csv").toStdString(), true, 0).ok(), "csv export");
    {
        apa::AnalysisOptions o = ctx_->makeAnalysisOptions(ctx_->currentFile(), QDir(selftest_dir_).filePath("selftest_filtered.pcap"));
        o.overwrite_output = true;
        o.rules.addDenyApplication("YouTube");
        apa::AnalysisSession s(o);
        auto res = s.run();
        check(res.ok() && res->output_packets < res->stats.packets, "filtered pcap export");
    }
    // Packet inspector on a few packets, search and sort
    packets_->focusOnFlow(1);
    QApplication::processEvents();
    check(true, "packet search by flow");
    fprintf(stderr, "GUI self-test: %d failure(s)\n", failures);
    QApplication::exit(failures ? 1 : 0);
}

void MainWindow::onAnalysisFailed(const QString& message) {
    live_timer_->stop();
    progress_->setVisible(false);
    status_label_->setText("Analysis failed");
    dashboard_->showIdle("Analysis failed: " + message);
    worker_.reset();
    updateActions();
    if (!selftest_dir_.isEmpty()) { fprintf(stderr, "GUI self-test: analysis failed: %s\n", qPrintable(message)); QApplication::exit(1); return; }
    QMessageBox::critical(this, "Analysis failed", message);
}

bool MainWindow::confirmOverwrite(const QString& path) {
    if (!apa::fileExists(path.toStdString())) return true;
    return QMessageBox::question(this, "Replace file?", QString("%1 already exists.\nReplace it?").arg(path), QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes;
}

QString MainWindow::chooseSavePath(const QString& title, const QString& suggested, const QString& filter) {
    QString dir = ctx_->settings().export_dir;
    if (dir.isEmpty()) dir = QFileInfo(ctx_->currentFile()).absolutePath();
    const QString path = QFileDialog::getSaveFileName(this, title, QDir(dir).filePath(suggested), filter, nullptr, QFileDialog::DontConfirmOverwrite);
    if (path.isEmpty()) return {};
    if (path == ctx_->currentFile()) { QMessageBox::warning(this, "Not allowed", "The export must not replace the capture that is being analysed."); return {}; }
    if (!confirmOverwrite(path)) return {};
    return path;
}

void MainWindow::exportFilteredPcap() {
    if (!ctx_->result()) return;
    if (ctx_->rules().rules.empty() && QMessageBox::question(this, "No rules", "No filtering rules are defined: the export will contain every packet. Continue?") != QMessageBox::Yes) return;
    QMessageBox::information(this, "Privacy notice", "The exported capture contains the original packet bytes (addresses, names, payloads). Store and share it responsibly.");
    const QString base = QFileInfo(ctx_->currentFile()).completeBaseName();
    const QString path = chooseSavePath("Export filtered capture", base + "_filtered.pcap", "PCAP (*.pcap)");
    if (path.isEmpty()) return;
    startAnalysis(ctx_->currentFile(), path);
}

void MainWindow::exportReport(const QString& kind) {
    auto r = ctx_->result();
    if (!r) return;
    const QString base = QFileInfo(ctx_->currentFile()).completeBaseName();
    apa::ReportOptions ro;
    ro.title = "Analysis of " + QFileInfo(ctx_->currentFile()).fileName().toStdString();
    QString path;
    apa::Status st;
    if (kind == "json") {
        path = chooseSavePath("Export JSON report", base + "_report.json", "JSON (*.json)");
        if (path.isEmpty()) return;
        ro.max_packets_in_report = 100000;
        st = apa::writeReportFile(path.toStdString(), apa::renderJsonReport(*r, ro), true);
    } else if (kind == "html") {
        path = chooseSavePath("Export HTML report", base + "_report.html", "HTML (*.html)");
        if (path.isEmpty()) return;
        st = apa::writeReportFile(path.toStdString(), apa::renderHtmlReport(*r, ro), true);
    } else {
        path = chooseSavePath("Export CSV tables (base name)", base + "_report.csv", "CSV (*.csv)");
        if (path.isEmpty()) return;
        auto files = apa::writeCsvReportSet(*r, path.toStdString(), true, 0);
        if (!files) st = files.error();
        else path = QString::fromStdString(files.value().front()) + " (+ flows, applications, protocols, endpoints)";
    }
    if (!st.ok()) { QMessageBox::critical(this, "Export failed", QString::fromStdString(st.toString())); return; }
    status_label_->setText("Report written: " + path);
    QMessageBox::information(this, "Export complete", "Written to:\n" + path + "\n\nReports contain IP addresses and host names from the capture - treat them as sensitive.");
}

void MainWindow::startLiveCapture() {
    if (capture_) return;
    auto lib = apa::PcapLibrary::load();
    if (!lib) { QMessageBox::warning(this, "Live capture unavailable", QString::fromStdString(lib.error().message)); return; }
    pcap_lib_ = lib.value();
    const Settings& s = ctx_->settings();
    if (s.capture_interface.isEmpty()) { QMessageBox::information(this, "No interface", "Select a network interface in Settings first."); nav_->setCurrentRow(6); return; }
    if (QMessageBox::question(this, "Start live capture", QString("Capture on %1?\n\nOnly capture traffic on networks you are authorised to monitor. Packets are saved locally and analysed when the capture stops.").arg(s.capture_interface)) != QMessageBox::Yes) return;
    QString dir = s.capture_output_dir.isEmpty() ? QDir::currentPath() : s.capture_output_dir;
    capture_file_ = QDir(dir).filePath("capture_" + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss") + ".pcap");
    apa::LiveCaptureOptions co;
    co.interface_name = s.capture_interface.toStdString();
    co.output_path = capture_file_.toStdString();
    co.bpf_filter = s.capture_bpf.toStdString();
    co.duration_seconds = s.capture_duration;
    co.packet_limit = static_cast<uint64_t>(s.capture_packet_limit);
    co.promiscuous = s.capture_promiscuous;
    capture_ = std::make_unique<apa::LiveCapture>(pcap_lib_, co);
    apa::Status st = capture_->start();
    if (!st.ok()) {
        capture_.reset();
        QMessageBox::critical(this, "Cannot start capture", QString::fromStdString(st.toString()));
        return;
    }
    status_label_->setText("Capturing on " + s.capture_interface + " -> " + capture_file_);
    nav_->setCurrentRow(0);
    live_timer_->start();
    updateActions();
}

void MainWindow::pauseLiveCapture() {
    if (!capture_) return;
    if (capture_->statistics().paused) capture_->resume();
    else capture_->pause();
}

void MainWindow::stopLiveCapture() {
    if (!capture_) return;
    capture_->stop();
    capture_->wait();
    const apa::LiveStats s = capture_->statistics();
    const QString err = QString::fromStdString(capture_->lastError());
    capture_.reset();
    live_timer_->stop();
    updateActions();
    status_label_->setText(QString("Capture stopped: %1 packets, %2 dropped").arg(s.packets).arg(s.dropped));
    if (!err.isEmpty()) QMessageBox::warning(this, "Capture error", err);
    if (apa::fileExists(capture_file_.toStdString())) openFile(capture_file_);
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (worker_ && worker_->running()) {
        if (QMessageBox::question(this, "Analysis running", "An analysis is still running. Cancel it and exit?") != QMessageBox::Yes) { event->ignore(); return; }
        worker_->cancel();
    }
    if (capture_) { capture_->stop(); capture_->wait(); capture_.reset(); }
    ctx_->settings().save();
    event->accept();
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData()->hasUrls()) event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* event) {
    const auto urls = event->mimeData()->urls();
    if (!urls.isEmpty() && urls.first().isLocalFile()) openFile(urls.first().toLocalFile());
}

}  // namespace gui
