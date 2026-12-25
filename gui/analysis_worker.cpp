// SPDX-License-Identifier: MIT
#include "analysis_worker.hpp"

namespace gui {

AnalysisWorker::AnalysisWorker(apa::AnalysisOptions options, QObject* parent) : QObject(parent), options_(std::move(options)) {
    static bool registered = false;
    if (!registered) {
        qRegisterMetaType<apa::ProgressInfo>("apa::ProgressInfo");
        qRegisterMetaType<std::shared_ptr<const apa::AnalysisResult>>("std::shared_ptr<const apa::AnalysisResult>");
        registered = true;
    }
    session_ = std::make_unique<apa::AnalysisSession>(options_);
}

AnalysisWorker::~AnalysisWorker() {
    if (thread_) {
        session_->cancel();
        thread_->quit();
        thread_->wait();
    }
}

void AnalysisWorker::start() {
    if (running_) return;
    running_ = true;
    thread_ = new QThread(this);
    session_->setProgressCallback([this](const apa::ProgressInfo& p) { emit progress(p); }, 150);
    // The session runs inside the QThread; signals are queued to the GUI thread.
    QObject::connect(thread_, &QThread::started, [this] { run(); });
    QObject::connect(thread_, &QThread::finished, thread_, &QObject::deleteLater);
    thread_->start();
}

void AnalysisWorker::run() {
    auto result = session_->run();
    running_ = false;
    if (result.ok()) {
        emit finished(std::make_shared<const apa::AnalysisResult>(std::move(result.value())));
    } else {
        emit failed(QString::fromStdString(result.error().toString()));
    }
    thread_->quit();
}

void AnalysisWorker::cancel() { session_->cancel(); }

apa::CaptureStatistics AnalysisWorker::statisticsSnapshot() const { return session_->statisticsSnapshot(); }
std::vector<apa::FlowSummary> AnalysisWorker::activeFlowsSnapshot(std::size_t max_flows) const { return session_->activeFlowsSnapshot(max_flows); }
std::size_t AnalysisWorker::packetsIndexed() const { return session_->packetsIndexed(); }

}  // namespace gui
