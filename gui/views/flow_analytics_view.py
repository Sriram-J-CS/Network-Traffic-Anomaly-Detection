from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton
)
from PyQt6.QtCore import Qt

class FlowAnalyticsView(QWidget):
    """IP Connection Matrix & Top Talkers Network Analytics Console."""
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.flow_tracker = main_window.flow_tracker
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Header Title
        lbl_header = QLabel("IP FLOW & HOST TRAFFIC ANALYTICS")
        lbl_header.setStyleSheet("color: #f8fafc; font-size: 20px; font-weight: 800; letter-spacing: 1px;")
        layout.addWidget(lbl_header)

        # Top Section: Top Talkers Table
        top_frame = QFrame()
        top_frame.setProperty("class", "CardFrame")
        tf_layout = QVBoxLayout(top_frame)

        lbl_tt = QLabel("TOP CONSUMING TALKER HOSTS")
        lbl_tt.setStyleSheet("color: #38bdf8; font-weight: bold; font-size: 14px;")
        tf_layout.addWidget(lbl_tt)

        self.table_talkers = QTableWidget(0, 5)
        self.table_talkers.setHorizontalHeaderLabels([
            "IP Address", "Total Data (KB)", "Total Packets", "Unique Peers", "Unique Target Ports"
        ])
        self.table_talkers.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_talkers.verticalHeader().setVisible(False)
        self.table_talkers.setMaximumHeight(180)
        tf_layout.addWidget(self.table_talkers)

        layout.addWidget(top_frame)

        # Bottom Section: Active Stateful Flows Table
        bottom_frame = QFrame()
        bottom_frame.setProperty("class", "CardFrame")
        bf_layout = QVBoxLayout(bottom_frame)

        bf_header = QHBoxLayout()
        lbl_flows = QLabel("ACTIVE STATEFUL IP CONNECTIONS MATRIX")
        lbl_flows.setStyleSheet("color: #38bdf8; font-weight: bold; font-size: 14px;")
        bf_header.addWidget(lbl_flows)
        bf_header.addStretch()

        btn_refresh = QPushButton("🔄 Refresh Analytics")
        btn_refresh.setProperty("class", "SecondaryButton")
        btn_refresh.clicked.connect(self.update_analytics)
        bf_header.addWidget(btn_refresh)
        bf_layout.addLayout(bf_header)

        self.table_flows = QTableWidget(0, 6)
        self.table_flows.setHorizontalHeaderLabels([
            "Source IP", "Destination IP", "Protocol", "Volume (KB)", "Packets", "Destination Ports Count"
        ])
        self.table_flows.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_flows.verticalHeader().setVisible(False)
        bf_layout.addWidget(self.table_flows)

        layout.addWidget(bottom_frame)

    def update_analytics(self):
        # Update Top Talkers
        talkers = self.flow_tracker.get_top_talkers(n=5)
        self.table_talkers.setRowCount(0)
        for r, t in enumerate(talkers):
            self.table_talkers.insertRow(r)
            self.table_talkers.setItem(r, 0, QTableWidgetItem(t['ip']))
            self.table_talkers.setItem(r, 1, QTableWidgetItem(f"{t['total_kb']:,}"))
            self.table_talkers.setItem(r, 2, QTableWidgetItem(f"{t['total_pkts']:,}"))
            self.table_talkers.setItem(r, 3, QTableWidgetItem(str(t['unique_peers'])))
            self.table_talkers.setItem(r, 4, QTableWidgetItem(str(t['unique_ports'])))

        # Update Active Flows
        flows = self.flow_tracker.get_active_flows(limit=50)
        self.table_flows.setRowCount(0)
        for r, f in enumerate(flows):
            self.table_flows.insertRow(r)
            self.table_flows.setItem(r, 0, QTableWidgetItem(f['src_ip']))
            self.table_flows.setItem(r, 1, QTableWidgetItem(f['dst_ip']))
            self.table_flows.setItem(r, 2, QTableWidgetItem(f['protocol']))
            self.table_flows.setItem(r, 3, QTableWidgetItem(f"{f['kb']:,}"))
            self.table_flows.setItem(r, 4, QTableWidgetItem(f"{f['total_packets']:,}"))
            self.table_flows.setItem(r, 5, QTableWidgetItem(str(f['dst_ports_count'])))
