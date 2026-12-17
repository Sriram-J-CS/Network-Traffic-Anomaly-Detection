from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView,
    QComboBox, QLineEdit, QMessageBox, QDialog, QTextEdit
)
from PyQt6.QtCore import Qt
from gui.widgets.status_badge import StatusBadge

class AlertDetailsDialog(QDialog):
    """Modal dialog displaying comprehensive threat packet inspection."""
    def __init__(self, alert_data, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Security Alert Inspection #{alert_data.get('id', '')}")
        self.resize(550, 420)
        self.setStyleSheet("background-color: #111827; color: #e2e8f0;")

        layout = QVBoxLayout(self)

        lbl_title = QLabel(f"THREAT INCIDENT DETAILS: {alert_data.get('attack_type', '').upper()}")
        lbl_title.setStyleSheet("color: #ef4444; font-weight: bold; font-size: 16px;")
        layout.addWidget(lbl_title)

        info_text = f"""
<b>Timestamp:</b> {alert_data.get('datetime_str')}<br>
<b>Severity Level:</b> {alert_data.get('severity')}<br>
<b>Source IP:</b> {alert_data.get('src_ip')}<br>
<b>Destination IP:</b> {alert_data.get('dst_ip')}<br>
<b>Source Port:</b> {alert_data.get('src_port')}<br>
<b>Destination Port:</b> {alert_data.get('dst_port')}<br>
<b>Protocol:</b> {alert_data.get('protocol')}<br>
<b>Threat Confidence Score:</b> {alert_data.get('threat_score')}<br>
<b>Mitigation Status:</b> {alert_data.get('mitigation_status')}<br>
        """
        lbl_info = QLabel(info_text)
        lbl_info.setTextFormat(Qt.TextFormat.RichText)
        lbl_info.setStyleSheet("background: #1e293b; padding: 12px; border-radius: 6px; font-size: 13px;")
        layout.addWidget(lbl_info)

        lbl_det_header = QLabel("Diagnostic Log Payload:")
        lbl_det_header.setStyleSheet("font-weight: bold; margin-top: 8px;")
        layout.addWidget(lbl_det_header)

        txt_details = QTextEdit()
        txt_details.setReadOnly(True)
        txt_details.setPlainText(alert_data.get('details', 'No raw payload details provided.'))
        txt_details.setStyleSheet("background: #0f172a; border: 1px solid #334155; color: #38bdf8;")
        layout.addWidget(txt_details)

        btn_close = QPushButton("Close Inspection Window")
        btn_close.setProperty("class", "PrimaryButton")
        btn_close.clicked.connect(self.accept)
        layout.addWidget(btn_close)


class AlertsView(QWidget):
    """Alert Management & Threat Mitigation Console."""
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.db = main_window.db
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Header Title
        lbl_header = QLabel("SECURITY INCIDENT & THREAT MITIGATION CENTER")
        lbl_header.setStyleSheet("color: #f8fafc; font-size: 20px; font-weight: 800; letter-spacing: 1px;")
        layout.addWidget(lbl_header)

        # Search & Filter Toolbar
        toolbar = QHBoxLayout()

        lbl_filter = QLabel("Severity Filter:")
        lbl_filter.setStyleSheet("color: #94a3b8; font-weight: 600;")
        toolbar.addWidget(lbl_filter)

        self.cmb_severity = QComboBox()
        self.cmb_severity.addItems(["All", "Critical", "High", "Medium", "Low"])
        self.cmb_severity.currentTextChanged.connect(self.load_alerts)
        toolbar.addWidget(self.cmb_severity)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Search by IP address, Attack Type, or Protocol...")
        self.txt_search.textChanged.connect(self.filter_alerts_local)
        toolbar.addWidget(self.txt_search)

        btn_refresh = QPushButton("🔄 Refresh")
        btn_refresh.setProperty("class", "SecondaryButton")
        btn_refresh.clicked.connect(self.load_alerts)
        toolbar.addWidget(btn_refresh)

        layout.addLayout(toolbar)

        # Alert Table
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels([
            "ID", "Timestamp", "Severity", "Attack Type", "Source IP", "Protocol", "Threat Score", "Actions"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)

        # Bottom Actions Bar
        actions_bar = QHBoxLayout()
        btn_block = QPushButton("🚫 Block Selected Source IP")
        btn_block.setProperty("class", "DangerButton")
        btn_block.clicked.connect(self.block_selected_ip)
        actions_bar.addWidget(btn_block)

        btn_resolve = QPushButton("✔ Mark As Mitigated")
        btn_resolve.setProperty("class", "PrimaryButton")
        btn_resolve.clicked.connect(self.resolve_selected_alert)
        actions_bar.addWidget(btn_resolve)

        actions_bar.addStretch()

        btn_export = QPushButton("📥 Export Alert Logs (CSV)")
        btn_export.setProperty("class", "SecondaryButton")
        btn_export.clicked.connect(self.export_csv)
        actions_bar.addWidget(btn_export)

        layout.addLayout(actions_bar)
        self.raw_alerts = []

    def load_alerts(self):
        sev = self.cmb_severity.currentText()
        self.raw_alerts = self.db.get_recent_alerts(limit=200, severity=sev)
        self.populate_table(self.raw_alerts)

    def populate_table(self, alerts_list):
        self.table.setRowCount(0)
        for row_idx, alert in enumerate(alerts_list):
            self.table.insertRow(row_idx)
            self.table.setItem(row_idx, 0, QTableWidgetItem(str(alert.get('id', ''))))
            self.table.setItem(row_idx, 1, QTableWidgetItem(str(alert.get('datetime_str', ''))))

            badge = StatusBadge(alert.get('severity', 'Medium'), alert.get('severity', 'Medium'))
            self.table.setCellWidget(row_idx, 2, badge)

            self.table.setItem(row_idx, 3, QTableWidgetItem(str(alert.get('attack_type', ''))))
            self.table.setItem(row_idx, 4, QTableWidgetItem(str(alert.get('src_ip', ''))))
            self.table.setItem(row_idx, 5, QTableWidgetItem(str(alert.get('protocol', ''))))
            self.table.setItem(row_idx, 6, QTableWidgetItem(f"{alert.get('threat_score', 0.0):.2f}"))

            # Inspect Button
            btn_inspect = QPushButton("Inspect Details")
            btn_inspect.setProperty("class", "SecondaryButton")
            btn_inspect.clicked.connect(lambda _, a=alert: self.inspect_alert(a))
            self.table.setCellWidget(row_idx, 7, btn_inspect)

    def filter_alerts_local(self):
        query = self.txt_search.text().strip().lower()
        if not query:
            self.populate_table(self.raw_alerts)
            return
        filtered = [
            a for a in self.raw_alerts
            if query in str(a.get('src_ip', '')).lower()
            or query in str(a.get('attack_type', '')).lower()
            or query in str(a.get('protocol', '')).lower()
        ]
        self.populate_table(filtered)

    def inspect_alert(self, alert_data):
        dialog = AlertDetailsDialog(alert_data, self)
        dialog.exec()

    def block_selected_ip(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "Selection Required", "Please select an alert row first.")
            return
        ip = self.table.item(row, 4).text()
        self.db.block_ip(ip, reason="Manual Mitigation from GUI Alert Console")
        QMessageBox.information(self, "IP Blocked", f"Source IP {ip} has been successfully added to firewall blacklist.")

    def resolve_selected_alert(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "Selection Required", "Please select an alert row first.")
            return
        alert_id = int(self.table.item(row, 0).text())
        self.db.update_alert_mitigation(alert_id, "Mitigated")
        QMessageBox.information(self, "Alert Resolved", f"Alert #{alert_id} marked as Mitigated.")
        self.load_alerts()

    def export_csv(self):
        try:
            import csv
            filepath = "security_alerts_report.csv"
            alerts = self.db.get_recent_alerts(limit=500)
            if not alerts:
                QMessageBox.information(self, "Export", "No alert records to export.")
                return
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=list(alerts[0].keys()))
                writer.writeheader()
                writer.writerows(alerts)
            QMessageBox.information(self, "Export Successful", f"Exported {len(alerts)} alerts to {filepath}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", str(e))
