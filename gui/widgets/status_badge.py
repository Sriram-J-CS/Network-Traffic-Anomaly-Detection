from PyQt6.QtWidgets import QLabel
from PyQt6.QtCore import Qt

class StatusBadge(QLabel):
    """Sleek colored status badge pill for severities and operational status."""
    SEVERITY_COLORS = {
        'Critical': ('#ef4444', '#7f1d1d'),
        'High': ('#f97316', '#7c2d12'),
        'Medium': ('#eab308', '#713f12'),
        'Low': ('#3b82f6', '#1e3a8a'),
        'Normal': ('#22c55e', '#14532d'),
        'Info': ('#06b6d4', '#164e63'),
        'Blocked': ('#a855f7', '#581c87')
    }

    def __init__(self, text="Normal", severity="Normal", parent=None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_status(text, severity)

    def set_status(self, text, severity="Normal"):
        self.setText(text.upper())
        fg, bg = self.SEVERITY_COLORS.get(severity, ('#94a3b8', '#1e293b'))
        self.setStyleSheet(f"""
            QLabel {{
                background-color: {bg};
                color: {fg};
                border: 1px solid {fg};
                border-radius: 4px;
                padding: 4px 8px;
                font-size: 11px;
                font-weight: bold;
                letter-spacing: 0.5px;
            }}
        """)
