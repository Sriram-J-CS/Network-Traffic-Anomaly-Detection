import os
import json
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QComboBox, QSlider, QSpinBox, QMessageBox, QGroupBox
)
from PyQt6.QtCore import Qt

class SettingsView(QWidget):
    """System Settings & Sniffer Interface Configuration Console."""
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.config = main_window.config
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Header Title
        lbl_header = QLabel("SYSTEM CONFIGURATION & SNIFFER SETTINGS")
        lbl_header.setStyleSheet("color: #f8fafc; font-size: 20px; font-weight: 800; letter-spacing: 1px;")
        layout.addWidget(lbl_header)

        # Settings Group 1: Packet Capture & Ingestion Engine
        grp_sniffer = QGroupBox("Packet Capture Engine Settings")
        grp_sniffer.setStyleSheet("QGroupBox { color: #38bdf8; font-weight: bold; border: 1px solid #1e293b; border-radius: 8px; margin-top: 10px; padding: 12px; }")
        s_layout = QVBoxLayout(grp_sniffer)

        s_row1 = QHBoxLayout()
        lbl_mode = QLabel("Capture Mode:")
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItems(["Synthetic Traffic Generator (Simulator)", "Real Network Interface Sniffer (Scapy)"])
        self.cmb_mode.setCurrentIndex(0 if self.config.get("sniffer", {}).get("mode") == "synthetic" else 1)
        s_row1.addWidget(lbl_mode)
        s_row1.addWidget(self.cmb_mode)
        s_row1.addStretch()
        s_layout.addLayout(s_row1)

        s_row2 = QHBoxLayout()
        lbl_iface = QLabel("Network Interface:")
        self.cmb_iface = QComboBox()
        self.cmb_iface.addItems(["Auto Select Default Interface", "Ethernet", "Wi-Fi", "Loopback (127.0.0.1)"])
        s_row2.addWidget(lbl_iface)
        s_row2.addWidget(self.cmb_iface)
        s_row2.addStretch()
        s_layout.addLayout(s_row2)

        layout.addWidget(grp_sniffer)

        # Settings Group 2: Threat Detection Sensitivity
        grp_thresh = QGroupBox("Detection Sensitivity & Thresholds")
        grp_thresh.setStyleSheet("QGroupBox { color: #38bdf8; font-weight: bold; border: 1px solid #1e293b; border-radius: 8px; margin-top: 10px; padding: 12px; }")
        t_layout = QVBoxLayout(grp_thresh)

        # DDoS PPS Threshold
        t_row1 = QHBoxLayout()
        lbl_ddos = QLabel("DDoS Trigger Threshold (Packets / sec):")
        self.spn_ddos = QSpinBox()
        self.spn_ddos.setRange(50, 2000)
        self.spn_ddos.setValue(self.config.get("threat_thresholds", {}).get("ddos_pps_threshold", 350))
        t_row1.addWidget(lbl_ddos)
        t_row1.addWidget(self.spn_ddos)
        t_row1.addStretch()
        t_layout.addLayout(t_row1)

        # Port Scan Threshold
        t_row2 = QHBoxLayout()
        lbl_scan = QLabel("Port Scan Trigger Threshold (Unique Ports / 5s):")
        self.spn_scan = QSpinBox()
        self.spn_scan.setRange(5, 100)
        self.spn_scan.setValue(self.config.get("threat_thresholds", {}).get("port_scan_unique_ports", 12))
        t_row2.addWidget(lbl_scan)
        t_row2.addWidget(self.spn_scan)
        t_row2.addStretch()
        t_layout.addLayout(t_row2)

        layout.addWidget(grp_thresh)

        # Save Button Bar
        save_bar = QHBoxLayout()
        btn_save = QPushButton("💾 Apply & Save Configuration")
        btn_save.setProperty("class", "PrimaryButton")
        btn_save.clicked.connect(self.save_settings)
        save_bar.addWidget(btn_save)

        btn_report = QPushButton("📄 Generate Security Executive Summary")
        btn_report.setProperty("class", "SecondaryButton")
        btn_report.clicked.connect(self.generate_report)
        save_bar.addWidget(btn_report)

        save_bar.addStretch()
        layout.addLayout(save_bar)
        layout.addStretch()

    def save_settings(self):
        new_mode = "synthetic" if self.cmb_mode.currentIndex() == 0 else "real"
        iface_map = {
            0: "auto",
            1: "Ethernet",
            2: "Wi-Fi",
            3: "127.0.0.1",
        }
        new_iface = iface_map.get(self.cmb_iface.currentIndex(), "auto")

        self.config.setdefault("sniffer", {})["mode"] = new_mode
        self.config["sniffer"]["interface"] = new_iface
        self.config.setdefault("threat_thresholds", {})["ddos_pps_threshold"] = self.spn_ddos.value()
        self.config["threat_thresholds"]["port_scan_unique_ports"] = self.spn_scan.value()

        try:
            with open("config.json", "w") as f:
                json.dump(self.config, f, indent=2)
            
            # Restart sniffer capture controller with new settings
            self.main_window.restart_capture_engine(new_mode, new_iface)
            QMessageBox.information(self, "Settings Saved", "Configuration saved and sniffer engine re-initialized.")
        except Exception as e:
            QMessageBox.critical(self, "Save Error", str(e))

    def generate_report(self):
        try:
            stats = self.main_window.db.get_summary_stats()
            report_text = f"""====================================================
NETSENTINEL AI - EXECUTIVE SECURITY AUDIT REPORT
Generated At: {self.main_window.config.get('app_name')} - {self.main_window.get_current_timestamp()}
====================================================

1. SUMMARY AUDIT METRICS:
----------------------------------------------------
Total Security Alerts Recorded : {stats.get('total_alerts')}
Critical Threats               : {stats.get('critical_alerts')}
Blacklisted / Blocked Hosts    : {stats.get('blocked_count')}
Average Packet Rate            : {stats.get('avg_pps')} pps
Average Traffic Bandwidth      : {stats.get('avg_kbps')} Kbps

2. ACTIVE DETECTOR STATUS:
----------------------------------------------------
Machine Learning Algorithm     : {self.main_window.anomaly_engine.algorithm} (Active)
Threat Signature Rules        : DDoS, TCP SYN Flood, Recon Port Scan, Exfiltration
Capture Engine Mode           : {self.main_window.capture_controller.mode.upper()}

====================================================
End of Security Report. Confidential Document.
====================================================
"""
            with open("security_summary_report.txt", "w") as f:
                f.write(report_text)
            QMessageBox.information(self, "Report Generated", "Executive summary saved to security_summary_report.txt")
        except Exception as e:
            QMessageBox.critical(self, "Report Error", str(e))
