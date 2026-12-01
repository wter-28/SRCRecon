#pragma once

#include <QColor>
#include <QString>

namespace src {
namespace theme {

/// 强度 / 风险等级对应的语义色（高=红、中=橙、低=蓝、信息=灰）。
/// 返回无效 QColor 表示该文本不是等级，调用方应跳过着色。
inline QColor severityColor(const QString &text)
{
    const QString t = text.trimmed();
    if (t == QStringLiteral("高"))
        return QColor(QStringLiteral("#c0392b"));
    if (t == QStringLiteral("中"))
        return QColor(QStringLiteral("#c2760a"));
    if (t == QStringLiteral("低"))
        return QColor(QStringLiteral("#2563eb"));
    if (t == QStringLiteral("信息"))
        return QColor(QStringLiteral("#6b7280"));
    return QColor();
}

/// 日志级别对应的前景色（适配深色日志面板）
inline QString logColor(const QString &level)
{
    if (level == QLatin1String("ok"))    return QStringLiteral("#6ee7a8");
    if (level == QLatin1String("warn"))  return QStringLiteral("#f0c674");
    if (level == QLatin1String("error")) return QStringLiteral("#ff8b7d");
    return QStringLiteral("#c8d0da");
}

/// 全局样式表：浅色专业风，强调层次与可读性
inline QString appStyleSheet()
{
    return QStringLiteral(R"QSS(
QMainWindow, QDialog { background: #f4f6f8; }
QWidget { color: #1f2933; }

QMenuBar { background: #ffffff; border-bottom: 1px solid #e3e8ef; padding: 2px 6px; }
QMenuBar::item { padding: 5px 11px; border-radius: 4px; background: transparent; }
QMenuBar::item:selected { background: #e8eef7; color: #12355b; }
QMenu { background: #ffffff; border: 1px solid #d7dee8; padding: 4px; }
QMenu::item { padding: 6px 24px 6px 18px; border-radius: 4px; }
QMenu::item:selected { background: #e8eef7; color: #12355b; }

QSplitter::handle { background: #e3e8ef; }
QSplitter::handle:horizontal { width: 1px; }

QGroupBox {
    background: #ffffff;
    border: 1px solid #e3e8ef;
    border-radius: 8px;
    margin-top: 16px;
    padding: 12px 10px 8px 10px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    color: #12355b;
}

QLineEdit, QSpinBox, QComboBox {
    background: #ffffff;
    border: 1px solid #cfd8e3;
    border-radius: 6px;
    padding: 5px 8px;
    selection-background-color: #cfe2ff;
    selection-color: #12355b;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid #2b6cb0; }
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {
    background: #f1f3f6; color: #98a2b3; border-color: #e3e8ef;
}
QComboBox::drop-down { border: none; width: 20px; }
QComboBox QAbstractItemView {
    border: 1px solid #d7dee8; background: #ffffff; outline: none;
    selection-background-color: #e8eef7; selection-color: #12355b;
}

QCheckBox { spacing: 8px; padding: 3px 0; }
QCheckBox::indicator {
    width: 14px; height: 14px;
    border: 1px solid #b9c4d2; border-radius: 4px; background: #ffffff;
}
QCheckBox::indicator:hover { border-color: #2b6cb0; }
QCheckBox::indicator:checked { background: #2b6cb0; border-color: #2b6cb0; }
QCheckBox:disabled { color: #98a2b3; }

QPushButton {
    background: #ffffff;
    border: 1px solid #cfd8e3;
    border-radius: 6px;
    padding: 6px 14px;
}
QPushButton:hover { background: #f4f8fd; border-color: #9db6d3; }
QPushButton:pressed { background: #e8eef7; }
QPushButton:disabled { color: #9aa5b1; background: #f1f3f6; border-color: #e3e8ef; }

QPushButton#primaryBtn {
    background: #2b6cb0; border: 1px solid #2b6cb0; color: #ffffff; font-weight: 600;
}
QPushButton#primaryBtn:hover { background: #2f6ba8; }
QPushButton#primaryBtn:pressed { background: #24507f; }
QPushButton#primaryBtn:disabled { background: #a9c0dd; border-color: #a9c0dd; color: #f0f4fa; }

QPushButton#dangerBtn { color: #b42318; border-color: #f0c2bd; }
QPushButton#dangerBtn:hover { background: #fdf3f2; border-color: #d99a93; }
QPushButton#dangerBtn:disabled { color: #c9ccd1; border-color: #e6e8eb; background: #f7f8fa; }

QTabWidget::pane {
    border: 1px solid #e3e8ef;
    border-radius: 8px;
    background: #ffffff;
}
QTabBar::tab {
    background: transparent;
    color: #5b6b7c;
    padding: 7px 14px;
    margin-right: 2px;
    border: 1px solid transparent;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}
QTabBar::tab:selected {
    background: #ffffff; color: #12355b; font-weight: 600;
    border-color: #e3e8ef; border-bottom-color: #ffffff;
}
QTabBar::tab:hover:!selected { color: #12355b; background: #eef3f9; }

QTableWidget {
    background: #ffffff;
    alternate-background-color: #f8fafc;
    border: none;
    gridline-color: #eef1f5;
    selection-background-color: #dbeafe;
    selection-color: #12355b;
}
QTableWidget::item { padding: 2px 6px; }
QHeaderView::section {
    background: #f1f4f8;
    color: #475467;
    padding: 6px 8px;
    border: none;
    border-right: 1px solid #e6eaf0;
    border-bottom: 1px solid #e3e8ef;
    font-weight: 600;
}
QTableCornerButton::section { background: #f1f4f8; border: none; }

QPlainTextEdit#logView {
    background: #1e2227;
    color: #d7dce2;
    border: 1px solid #2a2f36;
    border-radius: 6px;
    selection-background-color: #33507a;
    selection-color: #ffffff;
    font-family: Consolas, 'Microsoft YaHei';
    font-size: 12px;
}

QProgressBar {
    border: 1px solid #d7dee8;
    border-radius: 6px;
    background: #ffffff;
    text-align: center;
    height: 16px;
    font-size: 11px;
}
QProgressBar::chunk { background: #2b6cb0; border-radius: 5px; }

QStatusBar { background: #ffffff; border-top: 1px solid #e3e8ef; }
QStatusBar::item { border: none; }

QScrollArea { border: none; background: transparent; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #cbd5e1; border-radius: 5px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: #a8b6c8; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: #cbd5e1; border-radius: 5px; min-width: 30px; }
QScrollBar::handle:horizontal:hover { background: #a8b6c8; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: transparent; }

QLabel#sectionTitle {
    color: #12355b; font-weight: 600; font-size: 11px;
    padding: 8px 2px 2px 2px;
}
QLabel#hintLabel { color: #8a94a6; font-size: 11px; }
QLabel#statusHint { color: #5b6b7c; }
)QSS");
}

} // namespace theme
} // namespace src
