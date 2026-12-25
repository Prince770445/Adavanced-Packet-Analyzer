// SPDX-License-Identifier: MIT
#include "theme.hpp"

#include <QApplication>
#include <QPalette>
#include <QStyleFactory>

namespace gui {

namespace {
ThemeColors g_theme;
bool g_dark = true;

ThemeColors darkColors() {
    ThemeColors c;
    c.window = QColor("#111827");
    c.surface = QColor("#1f2937");
    c.surface_alt = QColor("#273449");
    c.border = QColor("#374151");
    c.text = QColor("#e5e7eb");
    c.text_muted = QColor("#9ca3af");
    c.accent = QColor("#3b82f6");
    c.accent_text = QColor("#ffffff");
    c.success = QColor("#22c55e");
    c.warning = QColor("#f59e0b");
    c.danger = QColor("#ef4444");
    c.chart_bg = QColor("#1f2937");
    c.series = {QColor("#60a5fa"), QColor("#34d399"), QColor("#fbbf24"), QColor("#f87171"), QColor("#a78bfa"), QColor("#22d3ee"), QColor("#f472b6"), QColor("#a3e635"), QColor("#fb923c"), QColor("#94a3b8")};
    return c;
}

ThemeColors lightColors() {
    ThemeColors c;
    c.window = QColor("#f3f4f6");
    c.surface = QColor("#ffffff");
    c.surface_alt = QColor("#eef2f7");
    c.border = QColor("#d1d5db");
    c.text = QColor("#111827");
    c.text_muted = QColor("#6b7280");
    c.accent = QColor("#2563eb");
    c.accent_text = QColor("#ffffff");
    c.success = QColor("#16a34a");
    c.warning = QColor("#d97706");
    c.danger = QColor("#dc2626");
    c.chart_bg = QColor("#ffffff");
    c.series = {QColor("#2563eb"), QColor("#16a34a"), QColor("#f59e0b"), QColor("#dc2626"), QColor("#7c3aed"), QColor("#0891b2"), QColor("#db2777"), QColor("#65a30d"), QColor("#ea580c"), QColor("#475569")};
    return c;
}
}  // namespace

const ThemeColors& currentTheme() { return g_theme; }
bool isDarkTheme() { return g_dark; }

void applyTheme(QApplication& app, const QString& name) {
    g_dark = name != "light";
    g_theme = g_dark ? darkColors() : lightColors();
    const ThemeColors& c = g_theme;
    app.setStyle(QStyleFactory::create("Fusion"));
    QPalette p;
    p.setColor(QPalette::Window, c.window);
    p.setColor(QPalette::WindowText, c.text);
    p.setColor(QPalette::Base, c.surface);
    p.setColor(QPalette::AlternateBase, c.surface_alt);
    p.setColor(QPalette::Text, c.text);
    p.setColor(QPalette::Button, c.surface);
    p.setColor(QPalette::ButtonText, c.text);
    p.setColor(QPalette::Highlight, c.accent);
    p.setColor(QPalette::HighlightedText, c.accent_text);
    p.setColor(QPalette::ToolTipBase, c.surface_alt);
    p.setColor(QPalette::ToolTipText, c.text);
    p.setColor(QPalette::PlaceholderText, c.text_muted);
    p.setColor(QPalette::Disabled, QPalette::Text, c.text_muted);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, c.text_muted);
    p.setColor(QPalette::Link, c.accent);
    app.setPalette(p);
    const QString sheet = QString(R"(
        QMainWindow, QDialog { background: %1; }
        QFrame#card { background: %2; border: 1px solid %4; border-radius: 10px; }
        QLabel#cardTitle { color: %6; font-size: 12px; }
        QLabel#cardValue { color: %5; font-size: 22px; font-weight: 600; }
        QLabel#pageTitle { color: %5; font-size: 20px; font-weight: 600; }
        QLabel#muted { color: %6; }
        QListWidget#nav { background: %2; border: none; border-right: 1px solid %4; outline: 0; font-size: 14px; }
        QListWidget#nav::item { padding: 10px 14px; border-radius: 6px; margin: 2px 6px; }
        QListWidget#nav::item:selected { background: %7; color: %8; }
        QListWidget#nav::item:hover:!selected { background: %3; }
        QTableView, QTreeView, QTreeWidget, QPlainTextEdit, QTextEdit, QListWidget { background: %2; alternate-background-color: %3; border: 1px solid %4; gridline-color: %4; selection-background-color: %7; selection-color: %8; }
        QHeaderView::section { background: %3; color: %5; padding: 5px; border: none; border-right: 1px solid %4; border-bottom: 1px solid %4; }
        QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox { background: %2; border: 1px solid %4; border-radius: 6px; padding: 5px 8px; color: %5; }
        QPushButton { background: %3; border: 1px solid %4; border-radius: 6px; padding: 6px 14px; color: %5; }
        QPushButton:hover { border-color: %7; }
        QPushButton:disabled { color: %6; }
        QPushButton#primary { background: %7; color: %8; border: none; }
        QPushButton#danger { background: %9; color: white; border: none; }
        QToolBar { background: %2; border-bottom: 1px solid %4; spacing: 6px; padding: 4px; }
        QStatusBar { background: %2; border-top: 1px solid %4; color: %6; }
        QProgressBar { background: %3; border: 1px solid %4; border-radius: 6px; text-align: center; color: %5; height: 16px; }
        QProgressBar::chunk { background: %7; border-radius: 5px; }
        QTabWidget::pane { border: 1px solid %4; }
        QTabBar::tab { background: %3; color: %5; padding: 6px 12px; border: 1px solid %4; border-bottom: none; }
        QTabBar::tab:selected { background: %2; }
        QGroupBox { border: 1px solid %4; border-radius: 8px; margin-top: 14px; padding-top: 8px; }
        QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: %6; }
        QSplitter::handle { background: %4; }
        QToolTip { background: %3; color: %5; border: 1px solid %4; }
        QCheckBox { color: %5; }
        QScrollBar:vertical { background: %2; width: 12px; } QScrollBar::handle:vertical { background: %4; border-radius: 5px; min-height: 24px; }
        QScrollBar:horizontal { background: %2; height: 12px; } QScrollBar::handle:horizontal { background: %4; border-radius: 5px; min-width: 24px; }
        QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
    )")
        .arg(c.window.name(), c.surface.name(), c.surface_alt.name(), c.border.name(), c.text.name(), c.text_muted.name(), c.accent.name(), c.accent_text.name(), c.danger.name());
    app.setStyleSheet(sheet);
}

}  // namespace gui
