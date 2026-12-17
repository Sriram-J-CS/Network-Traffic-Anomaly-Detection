"""
NetSentinel AI - Enterprise CyberSOC Dark Mode QSS Stylesheet
"""

DARK_SOC_THEME = """
/* Main Window & Core Colors */
QMainWindow, QWidget {
    background-color: #0b0f19;
    color: #e2e8f0;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}

/* Sidebar Navigation Panel */
#SidebarPanel {
    background-color: #111827;
    border-right: 1px solid #1f293d;
}

#SidebarTitle {
    color: #38bdf8;
    font-size: 18px;
    font-weight: bold;
    padding: 12px 16px;
    letter-spacing: 1px;
}

#SidebarSubtitle {
    color: #64748b;
    font-size: 11px;
    padding-left: 16px;
    padding-bottom: 20px;
}

/* Sidebar Navigation Buttons */
QPushButton.NavButton {
    background-color: transparent;
    color: #94a3b8;
    border: none;
    border-radius: 6px;
    padding: 12px 16px;
    text-align: left;
    font-size: 14px;
    font-weight: 500;
}

QPushButton.NavButton:hover {
    background-color: #1e293b;
    color: #f8fafc;
}

QPushButton.NavButton:checked, QPushButton.NavButton.active {
    background-color: #0284c7;
    color: #ffffff;
    font-weight: bold;
}

/* Cards & Glassmorphism Containers */
QFrame.CardFrame {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 14px;
}

QFrame.CardFrame:hover {
    border: 1px solid #334155;
}

/* Section Titles & Labels */
QLabel.SectionHeader {
    color: #f1f5f9;
    font-size: 16px;
    font-weight: bold;
    margin-bottom: 8px;
}

QLabel.MetricValue {
    font-size: 26px;
    font-weight: bold;
    color: #38bdf8;
}

QLabel.MetricLabel {
    color: #94a3b8;
    font-size: 12px;
    font-weight: 500;
}

/* Tables & Data Grids */
QTableWidget {
    background-color: #0f172a;
    gridline-color: #1e293b;
    border: 1px solid #1e293b;
    border-radius: 8px;
    color: #e2e8f0;
    selection-background-color: #0369a1;
    selection-color: #ffffff;
}

QTableWidget::item {
    padding: 8px;
}

QHeaderView::section {
    background-color: #1e293b;
    color: #38bdf8;
    font-weight: bold;
    border: none;
    padding: 8px;
    border-bottom: 2px solid #0284c7;
}

/* Standard Buttons */
QPushButton.PrimaryButton {
    background-color: #0284c7;
    color: #ffffff;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: bold;
}

QPushButton.PrimaryButton:hover {
    background-color: #0369a1;
}

QPushButton.PrimaryButton:pressed {
    background-color: #075985;
}

QPushButton.DangerButton {
    background-color: #dc2626;
    color: #ffffff;
    border: none;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: bold;
}

QPushButton.DangerButton:hover {
    background-color: #b91c1c;
}

QPushButton.SecondaryButton {
    background-color: #334155;
    color: #f8fafc;
    border: 1px solid #475569;
    border-radius: 6px;
    padding: 8px 16px;
}

QPushButton.SecondaryButton:hover {
    background-color: #475569;
}

/* Inputs, Combo Boxes & Sliders */
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #1e293b;
    border: 1px solid #334155;
    border-radius: 6px;
    color: #f8fafc;
    padding: 6px 10px;
}

QLineEdit:focus, QComboBox:focus {
    border: 1px solid #38bdf8;
}

QComboBox::drop-down {
    border: none;
}

QSlider::groove:horizontal {
    border: 1px solid #334155;
    height: 8px;
    background: #1e293b;
    margin: 2px 0;
    border-radius: 4px;
}

QSlider::handle:horizontal {
    background: #38bdf8;
    border: none;
    width: 16px;
    margin: -4px 0;
    border-radius: 8px;
}

/* Tab Widget */
QTabWidget::pane {
    border: 1px solid #1e293b;
    background: #111827;
    border-radius: 8px;
}

QTabBar::tab {
    background: #1e293b;
    color: #94a3b8;
    padding: 10px 20px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 2px;
    font-weight: 500;
}

QTabBar::tab:selected {
    background: #0284c7;
    color: #ffffff;
    font-weight: bold;
}

/* Scrollbars */
QScrollBar:vertical {
    background: #0f172a;
    width: 10px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background: #334155;
    min-height: 20px;
    border-radius: 5px;
}

QScrollBar::handle:vertical:hover {
    background: #475569;
}
"""
