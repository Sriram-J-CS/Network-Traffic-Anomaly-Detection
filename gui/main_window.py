import time
from datetime import datetime
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QLabel, QPushButton, QStackedWidget, QFrame
)
from PyQt6.QtCore import QTimer, Qt

from gui.styles import DARK_SOC_THEME
from gui.views.dashboard_view import DashboardView
from gui.views.alerts_view import AlertsView
from gui.views.ml_studio_view import MLStudioView
from gui.views.flow_analytics_view import FlowAnalyticsView
from gui.views.pcap_inspector_view import PCAPInspectorView
from gui.views.settings_view import SettingsView

from core.database import DatabaseManager
from core.packet_sniffer import NetworkCaptureController
from core.feature_extractor import FeatureExtractor
from core.anomaly_engine import AnomalyDetectionEngine
from core.flow_tracker import FlowTracker

class MainWindow(QMainWindow):
    """Main Application Window & Architecture Shell."""
    def __init__(self, config):
        super().__init__()
        self.config = config
        self.setWindowTitle(config.get("window", {}).get("title", "NetSentinel AI"))
        self.resize(
            config.get("window", {}).get("width", 1400),
            config.get("window", {}).get("height", 900)
        )

        # Initialize Core Engines
        self.db = DatabaseManager(config.get("database", {}).get("db_path", "traffic_logs.db"))
        self.feature_extractor = FeatureExtractor(window_sec=config.get("feature_extraction", {}).get("sliding_window_sec", 5))
        self.anomaly_engine = AnomalyDetectionEngine(config.get("anomaly_detection", {}))
        self.flow_tracker = FlowTracker()
        
        mode = config.get("sniffer", {}).get("mode", "synthetic")
        iface = config.get("sniffer", {}).get("interface", "auto")
        self.capture_controller = NetworkCaptureController(mode=mode, interface=iface)
        self.capture_controller.start()

        # Telemetry history buffer
        self.metrics_history = []

        # UI Setup
        self._init_ui()

        # Timer for real-time background processing loop (1000ms = 1s update cycle)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._process_realtime_loop)
        self.timer.start(1000)

    def _init_ui(self):
        self.setStyleSheet(DARK_SOC_THEME)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QHBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # 1. Left Sidebar Navigation Panel
        sidebar = QFrame()
        sidebar.setObjectName("SidebarPanel")
        sidebar.setFixedWidth(240)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(12, 20, 12, 20)
        sb_layout.setSpacing(6)

        lbl_title = QLabel("NETSENTINEL AI")
        lbl_title.setObjectName("SidebarTitle")
        lbl_sub = QLabel("Enterprise Traffic Anomaly System")
        lbl_sub.setObjectName("SidebarSubtitle")
        sb_layout.addWidget(lbl_title)
        sb_layout.addWidget(lbl_sub)

        # Sidebar Buttons
        self.nav_buttons = []
        nav_items = [
            ("📊 Dashboard", 0),
            ("🚨 Alert Center", 1),
            ("🧠 ML Model Studio", 2),
            ("🌐 Flow Analytics", 3),
            ("📁 PCAP Forensics", 4),
            ("⚙ System Settings", 5)
        ]

        for text, index in nav_items:
            btn = QPushButton(text)
            btn.setProperty("class", "NavButton")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _, idx=index: self.switch_view(idx))
            sb_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        sb_layout.addStretch()

        # Sidebar Footer Status
        mode_label = self.capture_controller.mode.upper()
        self.lbl_status = QLabel(f"🟢 CAPTURE ACTIVE ({mode_label})")
        self.lbl_status.setStyleSheet("color: #22c55e; font-weight: bold; font-size: 11px; padding: 10px;")
        sb_layout.addWidget(self.lbl_status)

        main_layout.addWidget(sidebar)

        # 2. Main QStackedWidget Views Panel
        self.stacked_widget = QStackedWidget()
        
        self.view_dashboard = DashboardView(self)
        self.view_alerts = AlertsView(self)
        self.view_ml = MLStudioView(self)
        self.view_flow = FlowAnalyticsView(self)
        self.view_pcap = PCAPInspectorView(self)
        self.view_settings = SettingsView(self)

        self.stacked_widget.addWidget(self.view_dashboard)
        self.stacked_widget.addWidget(self.view_alerts)
        self.stacked_widget.addWidget(self.view_ml)
        self.stacked_widget.addWidget(self.view_flow)
        self.stacked_widget.addWidget(self.view_pcap)
        self.stacked_widget.addWidget(self.view_settings)

        main_layout.addWidget(self.stacked_widget)

        # Default Active View
        self.switch_view(0)

    def switch_view(self, index):
        self.stacked_widget.setCurrentIndex(index)
        for i, btn in enumerate(self.nav_buttons):
            btn.setChecked(i == index)
            if i == index:
                btn.setStyleSheet("background-color: #0284c7; color: white; font-weight: bold;")
            else:
                btn.setStyleSheet("")

        # Refresh specific view data on navigate
        if index == 1:
            self.view_alerts.load_alerts()
        elif index == 3:
            self.view_flow.update_analytics()

    def trigger_attack(self, attack_name):
        self.capture_controller.trigger_attack_scenario(attack_name)

    def restart_capture_engine(self, mode, interface=None):
        self.capture_controller.mode = mode
        if interface is not None:
            self.capture_controller.interface = interface
        self.capture_controller.start()
        self.lbl_status.setText(f"🟢 CAPTURE ACTIVE ({mode.upper()})")

    def get_current_timestamp(self):
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _process_realtime_loop(self):
        """Core real-time background evaluation loop."""
        # 1. Fetch newly ingested raw packets from Queue
        packets = self.capture_controller.get_packets(max_count=200)
        for pkt in packets:
            self.feature_extractor.add_packet(pkt)
            self.flow_tracker.update_with_packet(pkt)

        # 2. Extract sliding window metrics
        current_metrics = self.feature_extractor.extract_features()
        
        # 3. Evaluate Anomaly ML Model & Heuristics
        is_anomaly, threat_score, detected_threats = self.anomaly_engine.predict_anomaly(current_metrics)
        current_metrics['is_anomaly'] = is_anomaly
        current_metrics['anomaly_score'] = threat_score

        # Log metric to database
        self.db.log_metric(current_metrics)

        # Maintain metric window history for charts
        self.metrics_history.append(current_metrics)
        if len(self.metrics_history) > 40:
            self.metrics_history.pop(0)

        # 4. Handle Threat Alerts
        if detected_threats:
            for t in detected_threats:
                pkt_sample = current_metrics['packet_list'][0] if current_metrics['packet_list'] else None
                alert_data = {
                    'severity': t.get('severity', 'High'),
                    'attack_type': t.get('attack_type', 'Anomaly'),
                    'src_ip': pkt_sample.src_ip if pkt_sample else '0.0.0.0',
                    'dst_ip': pkt_sample.dst_ip if pkt_sample else '0.0.0.0',
                    'src_port': pkt_sample.src_port if pkt_sample else 0,
                    'dst_port': pkt_sample.dst_port if pkt_sample else 0,
                    'protocol': pkt_sample.protocol if pkt_sample else 'TCP',
                    'threat_score': threat_score,
                    'details': t.get('details', '')
                }
                self.db.log_alert(alert_data)

        # 5. Update GUI Dashboard View
        summary_stats = self.db.get_summary_stats()
        recent_alerts = self.db.get_recent_alerts(limit=10)

        self.view_dashboard.update_dashboard_data(
            self.metrics_history,
            recent_alerts,
            summary_stats,
            current_metrics
        )

    def closeEvent(self, event):
        self.capture_controller.stop()
        event.accept()
