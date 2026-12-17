import sys
import os
import json
from PyQt6.QtWidgets import QApplication

from gui.main_window import MainWindow

def load_config():
    config_file = "config.json"
    if os.path.exists(config_file):
        try:
            with open(config_file, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "app_name": "NetSentinel AI",
        "window": {"width": 1400, "height": 900, "title": "NetSentinel AI - Real-Time Traffic Anomaly Detector"},
        "sniffer": {"mode": "synthetic", "interface": "auto"},
        "feature_extraction": {"sliding_window_sec": 5},
        "anomaly_detection": {"active_algorithm": "IsolationForest", "contamination": 0.08},
        "database": {"db_path": "traffic_logs.db"}
    }

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("NetSentinel AI")

    config = load_config()
    main_window = MainWindow(config)
    main_window.show()

    sys.exit(app.exec())

if __name__ == "__main__":
    main()
