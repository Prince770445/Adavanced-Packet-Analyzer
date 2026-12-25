// SPDX-License-Identifier: MIT
#include <QCheckBox>
#include <QDoubleSpinBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QScrollArea>
#include <QThread>
#include <QVBoxLayout>

#include "apa/capture/live_capture.hpp"
#include "pages.hpp"

namespace gui {

SettingsPage::SettingsPage(AppContext* ctx, QWidget* parent) : QWidget(parent), ctx_(ctx) {
    auto* outer = new QVBoxLayout(this);
    auto* title = new QLabel("Settings", this);
    title->setObjectName("pageTitle");
    outer->addWidget(title);
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* content = new QWidget(scroll);
    auto* layout = new QVBoxLayout(content);
    const Settings& s = ctx_->settings();

    // --- Capture ---
    auto* capture = new QGroupBox("Live capture (requires Npcap on Windows / libpcap on Linux and macOS)", content);
    auto* cf = new QFormLayout(capture);
    interface_ = new QComboBox(capture);
    auto* refresh = new QPushButton("Refresh interfaces", capture);
    auto* ih = new QHBoxLayout();
    ih->addWidget(interface_, 1);
    ih->addWidget(refresh);
    cf->addRow("Network interface", ih);
    capture_status_ = new QLabel(capture);
    capture_status_->setObjectName("muted");
    capture_status_->setWordWrap(true);
    cf->addRow("", capture_status_);
    bpf_ = new QLineEdit(s.capture_bpf, capture);
    bpf_->setPlaceholderText("optional capture filter, e.g. tcp port 443 or host 192.168.1.10");
    cf->addRow("Capture filter (BPF)", bpf_);
    duration_ = new QDoubleSpinBox(capture);
    duration_->setRange(0, 86400 * 7);
    duration_->setSpecialValueText("unlimited");
    duration_->setSuffix(" s");
    duration_->setValue(s.capture_duration);
    cf->addRow("Capture duration", duration_);
    packet_limit_ = new QSpinBox(capture);
    packet_limit_->setRange(0, 1000000000);
    packet_limit_->setSpecialValueText("unlimited");
    packet_limit_->setValue(s.capture_packet_limit);
    cf->addRow("Packet count limit", packet_limit_);
    promiscuous_ = new QCheckBox("Promiscuous mode (capture all frames the adapter sees)", capture);
    promiscuous_->setChecked(s.capture_promiscuous);
    cf->addRow("", promiscuous_);
    capture_dir_ = new QLineEdit(s.capture_output_dir, capture);
    auto* browse_cap = new QPushButton("Browse...", capture);
    auto* ch = new QHBoxLayout();
    ch->addWidget(capture_dir_, 1);
    ch->addWidget(browse_cap);
    cf->addRow("Save captures to", ch);
    auto* authorised = new QLabel("Only capture on networks and interfaces you are authorised to monitor. Captured data stays on this computer.", capture);
    authorised->setObjectName("muted");
    authorised->setWordWrap(true);
    cf->addRow("", authorised);
    layout->addWidget(capture);

    // --- Processing ---
    auto* proc = new QGroupBox("Processing and memory", content);
    auto* pf = new QFormLayout(proc);
    threads_ = new QSpinBox(proc);
    threads_->setRange(0, 64);
    threads_->setSpecialValueText("automatic");
    threads_->setValue(static_cast<int>(s.threads));
    threads_->setToolTip(QString("This computer reports %1 hardware threads. Measured throughput peaks around 4 workers; 1 = single-threaded.").arg(QThread::idealThreadCount()));
    pf->addRow("Worker threads", threads_);
    max_packets_ = new QSpinBox(proc);
    max_packets_->setRange(1000, 100000000);
    max_packets_->setSingleStep(100000);
    max_packets_->setValue(s.max_indexed_packets);
    max_packets_->setToolTip("Upper bound of packets kept in the packet list (about 150 bytes each). Statistics always cover every packet.");
    pf->addRow("Packet list limit (memory)", max_packets_);
    max_flows_ = new QSpinBox(proc);
    max_flows_->setRange(1000, 20000000);
    max_flows_->setSingleStep(10000);
    max_flows_->setValue(s.max_completed_flows);
    pf->addRow("Flow list limit (memory)", max_flows_);
    checksums_ = new QCheckBox("Validate IPv4 / TCP / UDP checksums", proc);
    checksums_->setChecked(s.validate_checksums);
    pf->addRow("", checksums_);
    filter_mode_ = new QComboBox(proc);
    filter_mode_->addItems({"automatic (two-pass when rules use applications/domains)", "streaming (decide per packet as it arrives)", "two-pass (exclude complete connections)"});
    filter_mode_->setCurrentIndex(s.filter_mode == "streaming" ? 1 : s.filter_mode == "two-pass" ? 2 : 0);
    pf->addRow("Offline filtering mode", filter_mode_);
    layout->addWidget(proc);

    // --- Appearance & export ---
    auto* app = new QGroupBox("Appearance and export", content);
    auto* af = new QFormLayout(app);
    theme_ = new QComboBox(app);
    theme_->addItems({"dark", "light"});
    theme_->setCurrentText(s.theme);
    af->addRow("Theme", theme_);
    export_dir_ = new QLineEdit(s.export_dir, app);
    auto* browse_exp = new QPushButton("Browse...", app);
    auto* eh = new QHBoxLayout();
    eh->addWidget(export_dir_, 1);
    eh->addWidget(browse_exp);
    af->addRow("Default export folder", eh);
    auto* privacy = new QLabel("Exports (PCAP, CSV, JSON, HTML) contain IP addresses, host names and other metadata from the capture. Existing files are never overwritten without confirmation.", app);
    privacy->setObjectName("muted");
    privacy->setWordWrap(true);
    af->addRow("", privacy);
    layout->addWidget(app);

    // --- Signatures ---
    auto* sig = new QGroupBox("Application classification rules (signature database)", content);
    auto* sf = new QFormLayout(sig);
    signatures_path_ = new QLineEdit(ctx_->signaturesPath(), sig);
    auto* browse_sig = new QPushButton("Browse...", sig);
    auto* reload_sig = new QPushButton("Reload", sig);
    auto* sh = new QHBoxLayout();
    sh->addWidget(signatures_path_, 1);
    sh->addWidget(browse_sig);
    sh->addWidget(reload_sig);
    sf->addRow("Signature file", sh);
    signatures_info_ = new QLabel(sig);
    signatures_info_->setObjectName("muted");
    signatures_info_->setWordWrap(true);
    sf->addRow("", signatures_info_);
    signatures_table_ = new QTableWidget(sig);
    signatures_table_->setColumnCount(3);
    signatures_table_->setHorizontalHeaderLabels({"Application", "Category", "Domains"});
    signatures_table_->horizontalHeader()->setStretchLastSection(true);
    signatures_table_->verticalHeader()->setVisible(false);
    signatures_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    signatures_table_->setMinimumHeight(220);
    sf->addRow(signatures_table_);
    auto* sig_note = new QLabel("Edit the JSON file in any text editor (domains match on label boundaries: \"x.com\" matches x.com and api.x.com, never netflix.com) and press Reload. Invalid files are rejected with a message.", sig);
    sig_note->setObjectName("muted");
    sig_note->setWordWrap(true);
    sf->addRow("", sig_note);
    layout->addWidget(sig);

    auto* apply = new QPushButton("Apply settings", content);
    apply->setObjectName("primary");
    layout->addWidget(apply, 0, Qt::AlignLeft);
    layout->addStretch();
    scroll->setWidget(content);
    outer->addWidget(scroll, 1);

    connect(apply, &QPushButton::clicked, this, &SettingsPage::apply);
    connect(refresh, &QPushButton::clicked, this, &SettingsPage::refreshInterfaces);
    connect(browse_cap, &QPushButton::clicked, this, [this] {
        const QString d = QFileDialog::getExistingDirectory(this, "Capture output folder", capture_dir_->text());
        if (!d.isEmpty()) capture_dir_->setText(d);
    });
    connect(browse_exp, &QPushButton::clicked, this, [this] {
        const QString d = QFileDialog::getExistingDirectory(this, "Export folder", export_dir_->text());
        if (!d.isEmpty()) export_dir_->setText(d);
    });
    connect(browse_sig, &QPushButton::clicked, this, [this] {
        const QString f = QFileDialog::getOpenFileName(this, "Signature database", signatures_path_->text(), "JSON (*.json)");
        if (f.isEmpty()) return;
        QString err;
        if (!ctx_->loadSignatures(f, &err)) { QMessageBox::critical(this, "Invalid signature file", err); return; }
        signatures_path_->setText(f);
        ctx_->settings().save();
        emit signaturesReloaded();
    });
    connect(reload_sig, &QPushButton::clicked, this, [this] {
        QString err;
        const QString path = signatures_path_->text();
        if (!ctx_->loadSignatures(path, &err)) { QMessageBox::critical(this, "Invalid signature file", err); return; }
        emit signaturesReloaded();
    });
    connect(ctx_, &AppContext::signaturesChanged, this, [this] {
        auto db = ctx_->signatures();
        signatures_table_->setRowCount(0);
        if (!db) { signatures_info_->setText("No signature database loaded - all applications are reported as unknown."); return; }
        std::size_t domains = 0;
        signatures_table_->setRowCount(static_cast<int>(db->applications().size()));
        for (int i = 0; i < static_cast<int>(db->applications().size()); ++i) {
            const auto& a = db->applications()[static_cast<std::size_t>(i)];
            domains += a.domains.size();
            QStringList d;
            for (const auto& x : a.domains) d << QString::fromStdString(x);
            signatures_table_->setItem(i, 0, new QTableWidgetItem(QString::fromStdString(a.name)));
            signatures_table_->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(a.category)));
            signatures_table_->setItem(i, 2, new QTableWidgetItem(d.join(", ")));
        }
        signatures_table_->resizeColumnsToContents();
        signatures_table_->horizontalHeader()->setStretchLastSection(true);
        signatures_info_->setText(QString("%1 applications, %2 domain patterns loaded from %3").arg(db->applications().size()).arg(domains).arg(QString::fromStdString(db->sourcePath())));
    });
    emit ctx_->signaturesChanged();
    refreshInterfaces();
}

void SettingsPage::refreshInterfaces() {
    interface_->clear();
    auto lib = apa::PcapLibrary::load();
    if (!lib) {
        capture_status_->setText(QString::fromStdString(lib.error().message));
        interface_->addItem("(live capture unavailable)");
        interface_->setEnabled(false);
        return;
    }
    auto devices = lib.value()->listInterfaces();
    if (!devices) {
        capture_status_->setText(QString::fromStdString(devices.error().message));
        interface_->setEnabled(false);
        return;
    }
    interface_->setEnabled(true);
    int select = 0;
    for (const auto& d : devices.value()) {
        QString label = QString::fromStdString(d.description.empty() ? d.name : d.description);
        if (!d.addresses.empty()) label += " [" + QString::fromStdString(d.addresses.front()) + "]";
        if (d.loopback) label += " (loopback)";
        if (!d.up) label += " (down)";
        interface_->addItem(label, QString::fromStdString(d.name));
        if (QString::fromStdString(d.name) == ctx_->settings().capture_interface) select = interface_->count() - 1;
    }
    interface_->setCurrentIndex(select);
    capture_status_->setText(QString("%1 interfaces found via %2").arg(devices.value().size()).arg(QString::fromStdString(lib.value()->version())));
}

void SettingsPage::apply() {
    Settings& s = ctx_->settings();
    s.capture_interface = interface_->currentData().toString();
    s.capture_bpf = bpf_->text().trimmed();
    s.capture_duration = duration_->value();
    s.capture_packet_limit = packet_limit_->value();
    s.capture_promiscuous = promiscuous_->isChecked();
    s.capture_output_dir = capture_dir_->text().trimmed();
    s.threads = static_cast<unsigned>(threads_->value());
    s.max_indexed_packets = max_packets_->value();
    s.max_completed_flows = max_flows_->value();
    s.validate_checksums = checksums_->isChecked();
    s.filter_mode = filter_mode_->currentIndex() == 1 ? "streaming" : filter_mode_->currentIndex() == 2 ? "two-pass" : "auto";
    s.export_dir = export_dir_->text().trimmed();
    const bool theme_changed = s.theme != theme_->currentText();
    s.theme = theme_->currentText();
    s.save();
    emit ctx_->settingsChanged();
    if (theme_changed) emit themeChanged(s.theme);
}

}  // namespace gui
