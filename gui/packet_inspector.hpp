// SPDX-License-Identifier: MIT
// Packet inspector pane: decoded layers (tree), raw bytes (hex + ASCII) and warnings.
#pragma once

#include <QPlainTextEdit>
#include <QTreeWidget>
#include <QWidget>
#include <memory>

#include "apa/capture/capture_reader.hpp"
#include "apa/engine/analysis_session.hpp"
#include "apa/filtering/rule.hpp"

namespace gui {

class PacketInspector : public QWidget {
    Q_OBJECT
public:
    explicit PacketInspector(QWidget* parent = nullptr);
    // Reads the packet bytes from `reader` (random access) and decodes them.
    void showPacket(apa::CaptureReader* reader, const apa::PacketRecord& record, const apa::AnalysisResult* result);
    void clear();
    void setRules(const apa::RuleSet& rules);

private:
    apa::RuleSet rules_;
    void populate(const apa::RawPacket& raw, const apa::PacketRecord& record, const apa::AnalysisResult* result);
    QTreeWidget* tree_;
    QPlainTextEdit* hex_;
    QPlainTextEdit* warnings_;
};

}  // namespace gui
