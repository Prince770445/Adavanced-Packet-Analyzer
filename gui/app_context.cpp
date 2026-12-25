// SPDX-License-Identifier: MIT
#include "app_context.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QSettings>
#include <QStandardPaths>

#include "apa/core/file_util.hpp"

namespace gui {

namespace {
QSettings makeStore() { return QSettings(QSettings::IniFormat, QSettings::UserScope, "AdvancedPacketAnalyzer", "packet_analyzer"); }
}  // namespace

void Settings::load() {
    QSettings s = makeStore();
    theme = s.value("appearance/theme", theme).toString();
    threads = s.value("processing/threads", 0).toUInt();
    max_indexed_packets = s.value("memory/max_indexed_packets", max_indexed_packets).toInt();
    max_completed_flows = s.value("memory/max_completed_flows", max_completed_flows).toInt();
    validate_checksums = s.value("processing/validate_checksums", true).toBool();
    filter_mode = s.value("processing/filter_mode", "auto").toString();
    export_dir = s.value("export/directory").toString();
    signatures_path = s.value("dpi/signatures_path").toString();
    rules_path = s.value("rules/path").toString();
    capture_interface = s.value("capture/interface").toString();
    capture_bpf = s.value("capture/bpf").toString();
    capture_duration = s.value("capture/duration", 0.0).toDouble();
    capture_packet_limit = s.value("capture/packet_limit", 0).toInt();
    capture_promiscuous = s.value("capture/promiscuous", false).toBool();
    capture_output_dir = s.value("capture/output_dir").toString();
    recent_files = s.value("files/recent").toStringList();
    if (max_indexed_packets < 1000) max_indexed_packets = 1000;
    if (max_completed_flows < 1000) max_completed_flows = 1000;
}

void Settings::save() const {
    QSettings s = makeStore();
    s.setValue("appearance/theme", theme);
    s.setValue("processing/threads", threads);
    s.setValue("memory/max_indexed_packets", max_indexed_packets);
    s.setValue("memory/max_completed_flows", max_completed_flows);
    s.setValue("processing/validate_checksums", validate_checksums);
    s.setValue("processing/filter_mode", filter_mode);
    s.setValue("export/directory", export_dir);
    s.setValue("dpi/signatures_path", signatures_path);
    s.setValue("rules/path", rules_path);
    s.setValue("capture/interface", capture_interface);
    s.setValue("capture/bpf", capture_bpf);
    s.setValue("capture/duration", capture_duration);
    s.setValue("capture/packet_limit", capture_packet_limit);
    s.setValue("capture/promiscuous", capture_promiscuous);
    s.setValue("capture/output_dir", capture_output_dir);
    s.setValue("files/recent", recent_files);
}

AppContext::AppContext(QObject* parent) : QObject(parent) {
    settings_.load();
    QString err;
    QString path = settings_.signatures_path;
    if (path.isEmpty() || !apa::fileExists(path.toStdString())) {
        path = QString::fromStdString(apa::SignatureDatabase::locateDefaultFile(apa::executableDirectory()));
    }
    if (!path.isEmpty()) loadSignatures(path, &err);
    if (!settings_.rules_path.isEmpty() && apa::fileExists(settings_.rules_path.toStdString())) {
        apa::RuleSet rs;
        if (rs.loadFromFile(settings_.rules_path.toStdString()).ok()) rules_ = std::move(rs);
    }
}

bool AppContext::loadSignatures(const QString& path, QString* error) {
    auto db = std::make_shared<apa::SignatureDatabase>();
    apa::Status st = db->loadFromFile(path.toStdString());
    if (!st.ok()) {
        if (error) *error = QString::fromStdString(st.toString());
        return false;
    }
    signatures_ = db;
    signatures_path_ = path;
    settings_.signatures_path = path;
    emit signaturesChanged();
    return true;
}

bool AppContext::reloadSignatures(QString* error) {
    if (signatures_path_.isEmpty()) {
        if (error) *error = "no signature file loaded";
        return false;
    }
    return loadSignatures(signatures_path_, error);
}

void AppContext::setRules(apa::RuleSet rules) {
    rules_ = std::move(rules);
    emit rulesChanged();
}

void AppContext::setResult(std::shared_ptr<const apa::AnalysisResult> result, const QString& source_path) {
    result_ = std::move(result);
    current_file_ = source_path;
    reader_.reset();
    if (!source_path.isEmpty()) {
        auto r = apa::openCaptureFile(source_path.toStdString());
        if (r.ok()) reader_ = std::move(r.value());
    }
    emit resultChanged();
}

apa::AnalysisOptions AppContext::makeAnalysisOptions(const QString& input, const QString& output) const {
    apa::AnalysisOptions o;
    o.input_path = input.toStdString();
    o.output_path = output.toStdString();
    o.rules = rules_;
    o.signatures = signatures_;
    o.threads = settings_.threads;
    o.max_indexed_packets = static_cast<std::size_t>(settings_.max_indexed_packets);
    o.max_completed_flows = static_cast<std::size_t>(settings_.max_completed_flows);
    o.validate_checksums = settings_.validate_checksums;
    if (settings_.filter_mode == "streaming") o.filter_mode = apa::FilterMode::Streaming;
    else if (settings_.filter_mode == "two-pass") o.filter_mode = apa::FilterMode::TwoPass;
    else o.filter_mode = apa::FilterMode::Auto;
    return o;
}

void AppContext::addRecentFile(const QString& path) {
    settings_.recent_files.removeAll(path);
    settings_.recent_files.prepend(path);
    while (settings_.recent_files.size() > 10) settings_.recent_files.removeLast();
    settings_.save();
}

QString formatBytesQ(uint64_t bytes) { return QString::fromStdString(apa::formatBytes(bytes)); }

}  // namespace gui
