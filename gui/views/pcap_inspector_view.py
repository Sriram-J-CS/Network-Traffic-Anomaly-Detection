from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox
)
from PyQt6.QtCore import Qt
from core.packet_sniffer import HAS_SCAPY, calculate_entropy, PacketData

class PCAPInspectorView(QWidget):
    """Offline PCAP Packet Viewer & Forensic Threat Inspector."""
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.anomaly_engine = main_window.anomaly_engine
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Header Title
        lbl_header = QLabel("OFFLINE PCAP PACKET FORENSICS & INSPECTOR")
        lbl_header.setStyleSheet("color: #f8fafc; font-size: 20px; font-weight: 800; letter-spacing: 1px;")
        layout.addWidget(lbl_header)

        # File Load Bar
        file_bar = QHBoxLayout()
        btn_browse = QPushButton("📁 Load PCAP File...")
        btn_browse.setProperty("class", "PrimaryButton")
        btn_browse.clicked.connect(self.load_pcap_file)
        file_bar.addWidget(btn_browse)

        self.lbl_filepath = QLabel("No PCAP file loaded.")
        self.lbl_filepath.setStyleSheet("color: #94a3b8; font-size: 13px; margin-left: 10px;")
        file_bar.addWidget(self.lbl_filepath)
        file_bar.addStretch()

        layout.addLayout(file_bar)

        # Summary Frame
        summary_frame = QFrame()
        summary_frame.setProperty("class", "CardFrame")
        sf_layout = QHBoxLayout(summary_frame)
        
        self.lbl_total_pkts = QLabel("Total Packets: <b>0</b>")
        self.lbl_total_anom = QLabel("Detected Anomalies: <b>0</b>")
        self.lbl_file_size = QLabel("File Status: <b>Idle</b>")
        
        for lbl in [self.lbl_total_pkts, self.lbl_total_anom, self.lbl_file_size]:
            lbl.setTextFormat(Qt.TextFormat.RichText)
            sf_layout.addWidget(lbl)
        
        layout.addWidget(summary_frame)

        # Packet Table
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "No.", "Source IP", "Destination IP", "Protocol", "Length", "Payload Entropy", "Anomaly Status"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)

    def load_pcap_file(self):
        filepath, _ = QFileDialog.getOpenFileName(self, "Open PCAP Capture File", "", "PCAP Files (*.pcap *.pcapng);;All Files (*)")
        if not filepath:
            return

        self.lbl_filepath.setText(filepath)

        if not HAS_SCAPY:
            QMessageBox.warning(self, "Scapy Required", "Scapy package is required to parse offline .pcap files.")
            return

        try:
            from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw
            scapy_pkts = rdpcap(filepath)
            
            self.table.setRowCount(0)
            anomaly_count = 0

            for idx, p in enumerate(scapy_pkts[:500]): # Limit preview to 500 packets
                if IP in p:
                    src_ip = p[IP].src
                    dst_ip = p[IP].dst
                    length = len(p)
                    proto = "TCP" if TCP in p else ("UDP" if UDP in p else ("ICMP" if ICMP in p else "OTHER"))
                    entropy = 0.0
                    if Raw in p:
                        entropy = calculate_entropy(p[Raw].load)

                    # Simple entropy heuristic flag for offline inspect
                    is_anom = entropy > 7.0 or length > 1400
                    if is_anom:
                        anomaly_count += 1

                    self.table.insertRow(idx)
                    self.table.setItem(idx, 0, QTableWidgetItem(str(idx + 1)))
                    self.table.setItem(idx, 1, QTableWidgetItem(src_ip))
                    self.table.setItem(idx, 2, QTableWidgetItem(dst_ip))
                    self.table.setItem(idx, 3, QTableWidgetItem(proto))
                    self.table.setItem(idx, 4, QTableWidgetItem(str(length)))
                    self.table.setItem(idx, 5, QTableWidgetItem(f"{entropy:.2f}"))
                    
                    status_item = QTableWidgetItem("ANOMALY" if is_anom else "CLEAN")
                    status_item.setForeground(Qt.GlobalColor.red if is_anom else Qt.GlobalColor.green)
                    self.table.setItem(idx, 6, status_item)

            self.lbl_total_pkts.setText(f"Total Packets Parsed: <b>{len(scapy_pkts)}</b>")
            self.lbl_total_anom.setText(f"Detected Threat Anomalies: <b style='color:#ef4444;'>{anomaly_count}</b>")
            self.lbl_file_size.setText(f"File Status: <b style='color:#22c55e;'>Loaded</b>")

        except Exception as e:
            QMessageBox.critical(self, "Parse Error", f"Failed to load PCAP file: {e}")
