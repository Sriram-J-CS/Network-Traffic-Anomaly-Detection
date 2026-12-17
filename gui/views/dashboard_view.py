from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView, QGroupBox
)
from PyQt6.QtCore import Qt
from gui.widgets.metric_card import MetricCard
from gui.widgets.chart_widget import RealtimeLineChartWidget, PieChartWidget
from gui.widgets.status_badge import StatusBadge

class DashboardView(QWidget):
    """Primary Security Operations Center (SOC) Dashboard."""
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Header Title & Quick Attack Ingestion Simulator Bar
        top_bar = QHBoxLayout()
        title_box = QVBoxLayout()
        lbl_header = QLabel("NETWORK THREAT MONITORING DASHBOARD")
        lbl_header.setStyleSheet("color: #f8fafc; font-size: 20px; font-weight: 800; letter-spacing: 1px;")
        lbl_sub = QLabel("Real-time telemetry analysis, ML anomaly isolation & attack detection")
        lbl_sub.setStyleSheet("color: #64748b; font-size: 12px;")
        title_box.addWidget(lbl_header)
        title_box.addWidget(lbl_sub)
        top_bar.addLayout(title_box)

        top_bar.addStretch()

        # Attack Simulator Trigger Controls
        sim_group = QGroupBox("Simulate Attack Scenario")
        sim_group.setStyleSheet("QGroupBox { color: #38bdf8; font-weight: bold; border: 1px solid #1e293b; border-radius: 6px; margin-top: 6px; padding: 6px;} QGroupBox::title { subcontrol-origin: margin; left: 10px; }")
        sim_layout = QHBoxLayout(sim_group)

        btn_ddos = QPushButton("⚡ DDoS Attack")
        btn_ddos.setProperty("class", "DangerButton")
        btn_ddos.clicked.connect(lambda: self.main_window.trigger_attack("ddos"))

        btn_scan = QPushButton("🔍 Port Scan")
        btn_scan.setStyleSheet("background-color: #f97316; color: white; border-radius: 6px; padding: 6px 12px; font-weight: bold;")
        btn_scan.clicked.connect(lambda: self.main_window.trigger_attack("port_scan"))

        btn_syn = QPushButton("💥 SYN Flood")
        btn_syn.setStyleSheet("background-color: #a855f7; color: white; border-radius: 6px; padding: 6px 12px; font-weight: bold;")
        btn_syn.clicked.connect(lambda: self.main_window.trigger_attack("syn_flood"))

        btn_exfil = QPushButton("☣ Exfiltration")
        btn_exfil.setStyleSheet("background-color: #eab308; color: black; border-radius: 6px; padding: 6px 12px; font-weight: bold;")
        btn_exfil.clicked.connect(lambda: self.main_window.trigger_attack("exfiltration"))

        sim_layout.addWidget(btn_ddos)
        sim_layout.addWidget(btn_scan)
        sim_layout.addWidget(btn_syn)
        sim_layout.addWidget(btn_exfil)

        top_bar.addWidget(sim_group)
        layout.addLayout(top_bar)

        # Metric Cards Row
        cards_layout = QHBoxLayout()
        self.card_pps = MetricCard("Packet Volume", "0", "pps", accent_color="#38bdf8")
        self.card_bps = MetricCard("Bandwidth", "0.0", "Kbps", accent_color="#34d399")
        self.card_threat = MetricCard("Threat Level", "NORMAL", "", accent_color="#22c55e")
        self.card_alerts = MetricCard("Total Alerts", "0", "events", accent_color="#f43f5e")

        cards_layout.addWidget(self.card_pps)
        cards_layout.addWidget(self.card_bps)
        cards_layout.addWidget(self.card_threat)
        cards_layout.addWidget(self.card_alerts)
        layout.addLayout(cards_layout)

        # Charts Section
        charts_layout = QHBoxLayout()

        # Real-time Line Chart Card Frame
        line_frame = QFrame()
        line_frame.setProperty("class", "CardFrame")
        lf_layout = QVBoxLayout(line_frame)
        lbl_chart1 = QLabel("LIVE BANDWIDTH & THREAT INDEX TIMELINE")
        lbl_chart1.setStyleSheet("color: #f1f5f9; font-weight: bold; font-size: 13px;")
        lf_layout.addWidget(lbl_chart1)
        self.chart_timeline = RealtimeLineChartWidget()
        lf_layout.addWidget(self.chart_timeline)
        charts_layout.addWidget(line_frame, stretch=2)

        # Protocol Pie Chart Card Frame
        pie_frame = QFrame()
        pie_frame.setProperty("class", "CardFrame")
        pf_layout = QVBoxLayout(pie_frame)
        lbl_chart2 = QLabel("PROTOCOL BREAKDOWN")
        lbl_chart2.setStyleSheet("color: #f1f5f9; font-weight: bold; font-size: 13px;")
        pf_layout.addWidget(lbl_chart2)
        self.chart_pie = PieChartWidget()
        pf_layout.addWidget(self.chart_pie)
        charts_layout.addWidget(pie_frame, stretch=1)

        layout.addLayout(charts_layout)

        # Bottom Row: Live Alert Feed Table
        alert_frame = QFrame()
        alert_frame.setProperty("class", "CardFrame")
        af_layout = QVBoxLayout(alert_frame)

        af_header = QHBoxLayout()
        lbl_alerts_title = QLabel("REAL-TIME SECURITY EVENTS FEED")
        lbl_alerts_title.setStyleSheet("color: #f1f5f9; font-weight: bold; font-size: 13px;")
        af_header.addWidget(lbl_alerts_title)
        af_header.addStretch()
        
        btn_view_all = QPushButton("View Alert Manager →")
        btn_view_all.setProperty("class", "SecondaryButton")
        btn_view_all.clicked.connect(lambda: self.main_window.switch_view(1))
        af_header.addWidget(btn_view_all)
        af_layout.addLayout(af_header)

        self.table_alerts = QTableWidget(0, 6)
        self.table_alerts.setHorizontalHeaderLabels([
            "Timestamp", "Severity", "Attack Type", "Source IP", "Protocol", "Threat Score"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setMaximumHeight(220)
        af_layout.addWidget(self.table_alerts)

        layout.addWidget(alert_frame)

    def update_dashboard_data(self, metrics_history, recent_alerts, summary_stats, current_metrics):
        """Update live telemetry metrics, chart frames and alert stream."""
        if not current_metrics:
            return

        pps = current_metrics.get('packets_per_sec', 0)
        bps = current_metrics.get('bytes_per_sec', 0)
        kbps = round((bps * 8) / 1000.0, 1)

        self.card_pps.update_value(f"{pps:,}")
        self.card_bps.update_value(f"{kbps:,}")
        self.card_alerts.update_value(summary_stats.get('total_alerts', 0))

        # Determine overall threat status
        crit_count = summary_stats.get('critical_alerts', 0)
        if crit_count > 0 or current_metrics.get('is_anomaly'):
            self.card_threat.update_value("HIGH ALERT")
            self.card_threat.lbl_value.setStyleSheet("color: #ef4444; font-size: 24px; font-weight: 800;")
        else:
            self.card_threat.update_value("NORMAL")
            self.card_threat.lbl_value.setStyleSheet("color: #22c55e; font-size: 24px; font-weight: 800;")

        # Update Timeline Chart
        timestamps = [m.get('datetime_str', '').split(' ')[-1] for m in metrics_history]
        pps_vals = [m.get('packets_per_sec', 0) for m in metrics_history]
        scores = [m.get('anomaly_score', 0.0) for m in metrics_history]
        self.chart_timeline.update_chart(timestamps, pps_vals, scores)

        # Update Protocol Pie
        proto_counts = {
            'TCP': current_metrics.get('tcp_count', 0),
            'UDP': current_metrics.get('udp_count', 0),
            'ICMP': current_metrics.get('icmp_count', 0),
            'Other': current_metrics.get('other_count', 0)
        }
        self.chart_pie.update_pie(proto_counts)

        # Populate Recent Alerts Table
        self.table_alerts.setRowCount(0)
        for row_idx, alert in enumerate(recent_alerts[:6]):
            self.table_alerts.insertRow(row_idx)
            self.table_alerts.setItem(row_idx, 0, QTableWidgetItem(alert.get('datetime_str', '')))
            
            # Severity Pill
            badge = StatusBadge(alert.get('severity', 'Medium'), alert.get('severity', 'Medium'))
            self.table_alerts.setCellWidget(row_idx, 1, badge)

            self.table_alerts.setItem(row_idx, 2, QTableWidgetItem(alert.get('attack_type', '')))
            self.table_alerts.setItem(row_idx, 3, QTableWidgetItem(alert.get('src_ip', '')))
            self.table_alerts.setItem(row_idx, 4, QTableWidgetItem(alert.get('protocol', '')))
            self.table_alerts.setItem(row_idx, 5, QTableWidgetItem(f"{alert.get('threat_score', 0.0):.2f}"))
