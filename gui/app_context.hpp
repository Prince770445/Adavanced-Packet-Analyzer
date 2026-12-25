// SPDX-License-Identifier: MIT
// Shared application state for the GUI: settings, signature database, rules
// and the most recent analysis result.
#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <memory>

#include "apa/capture/capture_reader.hpp"
#include "apa/engine/analysis_session.hpp"
#include "apa/filtering/rule.hpp"

namespace gui {

struct Settings {
    QString theme = "dark";                 // "dark" | "light"
    unsigned threads = 0;                   // 0 = automatic
    int max_indexed_packets = 2000000;
    int max_completed_flows = 500000;
    bool validate_checksums = true;
    QString filter_mode = "auto";           // auto | streaming | two-pass
    QString export_dir;
    QString signatures_path;
    QString rules_path;
    QString capture_interface;
    QString capture_bpf;
    double capture_duration = 0;
    int capture_packet_limit = 0;
    bool capture_promiscuous = false;
    QString capture_output_dir;
    QStringList recent_files;

    void load();
    void save() const;
};

class AppContext : public QObject {
    Q_OBJECT
public:
    explicit AppContext(QObject* parent = nullptr);

    Settings& settings() { return settings_; }
    const Settings& settings() const { return settings_; }

    std::shared_ptr<const apa::SignatureDatabase> signatures() const { return signatures_; }
    QString signaturesPath() const { return signatures_path_; }
    bool loadSignatures(const QString& path, QString* error);
    bool reloadSignatures(QString* error);

    apa::RuleSet& rules() { return rules_; }
    const apa::RuleSet& rules() const { return rules_; }
    void setRules(apa::RuleSet rules);

    std::shared_ptr<const apa::AnalysisResult> result() const { return result_; }
    void setResult(std::shared_ptr<const apa::AnalysisResult> result, const QString& source_path);
    QString currentFile() const { return current_file_; }
    apa::CaptureReader* reader() { return reader_.get(); }  // random access to the current capture (may be null)

    apa::AnalysisOptions makeAnalysisOptions(const QString& input, const QString& output = {}) const;
    void addRecentFile(const QString& path);

signals:
    void resultChanged();
    void rulesChanged();
    void signaturesChanged();
    void settingsChanged();

private:
    Settings settings_;
    std::shared_ptr<const apa::SignatureDatabase> signatures_;
    QString signatures_path_;
    apa::RuleSet rules_;
    std::shared_ptr<const apa::AnalysisResult> result_;
    QString current_file_;
    std::unique_ptr<apa::CaptureReader> reader_;
};

QString formatBytesQ(uint64_t bytes);

}  // namespace gui
