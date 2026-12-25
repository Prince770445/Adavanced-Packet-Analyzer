// SPDX-License-Identifier: MIT
// Runs an AnalysisSession on a background thread and relays progress / results
// to the GUI thread through queued signals. The GUI never blocks on analysis.
#pragma once

#include <QObject>
#include <QThread>
#include <memory>

#include "apa/engine/analysis_session.hpp"

Q_DECLARE_METATYPE(apa::ProgressInfo)
Q_DECLARE_METATYPE(std::shared_ptr<const apa::AnalysisResult>)

namespace gui {

class AnalysisWorker : public QObject {
    Q_OBJECT
public:
    explicit AnalysisWorker(apa::AnalysisOptions options, QObject* parent = nullptr);
    ~AnalysisWorker() override;

    // Starts the background thread; the worker deletes itself when finished.
    void start();
    void cancel();
    [[nodiscard]] bool running() const { return running_; }

    // Thread-safe snapshots for live dashboard updates while running.
    apa::CaptureStatistics statisticsSnapshot() const;
    std::vector<apa::FlowSummary> activeFlowsSnapshot(std::size_t max_flows) const;
    std::size_t packetsIndexed() const;

signals:
    void progress(const apa::ProgressInfo& info);
    void finished(std::shared_ptr<const apa::AnalysisResult> result);
    void failed(const QString& message);

private:
    void run();
    apa::AnalysisOptions options_;
    std::unique_ptr<apa::AnalysisSession> session_;
    QThread* thread_ = nullptr;
    bool running_ = false;
};

}  // namespace gui
