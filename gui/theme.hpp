// SPDX-License-Identifier: MIT
#pragma once

#include <QColor>
#include <QString>

class QApplication;

namespace gui {

struct ThemeColors {
    QColor window, surface, surface_alt, border, text, text_muted, accent, accent_text, success, warning, danger, chart_bg;
    QList<QColor> series;
};

void applyTheme(QApplication& app, const QString& name);
const ThemeColors& currentTheme();
bool isDarkTheme();

}  // namespace gui
