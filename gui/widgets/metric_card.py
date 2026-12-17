from PyQt6.QtWidgets import QFrame, QVBoxLayout, QLabel, QHBoxLayout
from PyQt6.QtCore import Qt

class MetricCard(QFrame):
    """Reusable metric overview summary card with title, value, unit, and indicator icon."""
    def __init__(self, title, initial_val="0", unit="", accent_color="#38bdf8", parent=None):
        super().__init__(parent)
        self.setProperty("class", "CardFrame")
        self.accent_color = accent_color

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        # Header Row
        header_layout = QHBoxLayout()
        self.lbl_title = QLabel(title)
        self.lbl_title.setStyleSheet("color: #94a3b8; font-size: 12px; font-weight: 600; text-transform: uppercase;")
        header_layout.addWidget(self.lbl_title)
        header_layout.addStretch()
        layout.addLayout(header_layout)

        # Value Row
        val_layout = QHBoxLayout()
        self.lbl_value = QLabel(str(initial_val))
        self.lbl_value.setStyleSheet(f"color: {accent_color}; font-size: 28px; font-weight: 800;")
        val_layout.addWidget(self.lbl_value)

        if unit:
            self.lbl_unit = QLabel(unit)
            self.lbl_unit.setStyleSheet("color: #64748b; font-size: 14px; font-weight: 500; margin-left: 4px;")
            val_layout.addWidget(self.lbl_unit)

        val_layout.addStretch()
        layout.addLayout(val_layout)

    def update_value(self, value, unit=None):
        self.lbl_value.setText(str(value))
        if unit and hasattr(self, 'lbl_unit'):
            self.lbl_unit.setText(unit)
