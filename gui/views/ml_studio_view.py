import numpy as np
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QComboBox, QDoubleSpinBox, QSpinBox, QMessageBox
)
from PyQt6.QtCore import Qt
from gui.widgets.chart_widget import RealtimeLineChartWidget

class MLStudioView(QWidget):
    """Machine Learning Model Training, Hyperparameter Tuning & Model Management Studio."""
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.engine = main_window.anomaly_engine
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Header Title
        lbl_header = QLabel("MACHINE LEARNING ANOMALY MODEL STUDIO")
        lbl_header.setStyleSheet("color: #f8fafc; font-size: 20px; font-weight: 800; letter-spacing: 1px;")
        layout.addWidget(lbl_header)

        # Controls & Settings Grid
        top_grid = QHBoxLayout()

        # Config Frame
        cfg_frame = QFrame()
        cfg_frame.setProperty("class", "CardFrame")
        cfg_layout = QVBoxLayout(cfg_frame)

        lbl_cfg_title = QLabel("MODEL SELECTION & HYPERPARAMETERS")
        lbl_cfg_title.setStyleSheet("color: #38bdf8; font-weight: bold; font-size: 14px;")
        cfg_layout.addWidget(lbl_cfg_title)

        # Algorithm Picker
        lbl_algo = QLabel("Algorithm:")
        self.cmb_algo = QComboBox()
        self.cmb_algo.addItems(["IsolationForest", "LocalOutlierFactor", "OneClassSVM"])
        cfg_layout.addWidget(lbl_algo)
        cfg_layout.addWidget(self.cmb_algo)

        # Contamination Rate Slider / Spinbox
        lbl_contam = QLabel("Contamination Factor (Expected Anomaly %):")
        self.spn_contam = QDoubleSpinBox()
        self.spn_contam.setRange(0.01, 0.30)
        self.spn_contam.setSingleStep(0.01)
        self.spn_contam.setValue(self.engine.contamination)
        cfg_layout.addWidget(lbl_contam)
        cfg_layout.addWidget(self.spn_contam)

        # Estimators (Isolation Forest)
        lbl_est = QLabel("Number of Trees / Estimators:")
        self.spn_est = QSpinBox()
        self.spn_est.setRange(10, 500)
        self.spn_est.setValue(self.engine.n_estimators)
        cfg_layout.addWidget(lbl_est)
        cfg_layout.addWidget(self.spn_est)

        # Action Buttons
        btn_train = QPushButton("🧠 Retrain Model On Captured Telemetry")
        btn_train.setProperty("class", "PrimaryButton")
        btn_train.clicked.connect(self.train_model)
        cfg_layout.addWidget(btn_train)

        btn_save = QPushButton("💾 Export Model Artifact (.joblib)")
        btn_save.setProperty("class", "SecondaryButton")
        btn_save.clicked.connect(self.save_model_weights)
        cfg_layout.addWidget(btn_save)

        btn_load = QPushButton("📂 Import Model Weights")
        btn_load.setProperty("class", "SecondaryButton")
        btn_load.clicked.connect(self.load_model_weights)
        cfg_layout.addWidget(btn_load)

        top_grid.addWidget(cfg_frame, stretch=1)

        # Model Info & Status Card Frame
        status_frame = QFrame()
        status_frame.setProperty("class", "CardFrame")
        st_layout = QVBoxLayout(status_frame)

        lbl_st_title = QLabel("MODEL ARTIFACT STATUS & HEALTH")
        lbl_st_title.setStyleSheet("color: #38bdf8; font-weight: bold; font-size: 14px;")
        st_layout.addWidget(lbl_st_title)

        self.lbl_info = QLabel()
        self.lbl_info.setTextFormat(Qt.TextFormat.RichText)
        self.update_model_info_label()
        st_layout.addWidget(self.lbl_info)

        st_layout.addStretch()
        top_grid.addWidget(status_frame, stretch=2)

        layout.addLayout(top_grid)

    def update_model_info_label(self):
        info_html = f"""
<div style="font-size: 13px; line-height: 1.6;">
<b>Active Algorithm:</b> <span style="color: #38bdf8;">{self.engine.algorithm}</span><br>
<b>Trained Status:</b> <span style="color: #22c55e;">{'READY & ACTIVE' if self.engine.is_trained else 'NOT TRAINED'}</span><br>
<b>Contamination Parameter:</b> {self.engine.contamination}<br>
<b>Number of Features:</b> 8 (pps, bps, avg_pkt_size, entropy, syn_ratio, unique_src_ips, unique_dst_ports, tcp_ratio)<br>
<b>Baseline Sample Size:</b> {len(self.engine.history_vectors)} sliding windows<br>
</div>
        """
        self.lbl_info.setText(info_html)

    def train_model(self):
        algo = self.cmb_algo.currentText()
        contam = self.spn_contam.value()
        n_est = self.spn_est.value()

        self.engine.contamination = contam
        self.engine.n_estimators = n_est

        # Gather feature history
        history = self.engine.history_vectors
        if len(history) < 10:
            # Generate synthetic baseline dataset if live history is short
            np.random.seed(42)
            normal_pps = np.random.normal(loc=30, scale=10, size=200).clip(5, 100)
            normal_bps = normal_pps * np.random.normal(loc=500, scale=100, size=200).clip(100, 1500)
            normal_avg_size = normal_bps / normal_pps
            normal_entropy = np.random.normal(loc=3.5, scale=0.5, size=200).clip(1.0, 5.5)
            normal_syn_ratio = np.random.normal(loc=0.1, scale=0.05, size=200).clip(0.0, 0.3)
            normal_src_ips = np.random.normal(loc=5, scale=2, size=200).clip(1, 15)
            normal_dst_ports = np.random.normal(loc=4, scale=1.5, size=200).clip(1, 10)
            normal_tcp_ratio = np.random.normal(loc=0.75, scale=0.1, size=200).clip(0.4, 0.95)

            X_data = np.column_stack([
                normal_pps, normal_bps, normal_avg_size, normal_entropy,
                normal_syn_ratio, normal_src_ips, normal_dst_ports, normal_tcp_ratio
            ])
        else:
            X_data = np.array(history)

        success = self.engine.fit_model(X_data, algorithm=algo)
        if success:
            self.update_model_info_label()
            QMessageBox.information(self, "Training Complete", f"Model trained successfully using {algo} algorithm.")
        else:
            QMessageBox.critical(self, "Training Failed", "Insufficient telemetry feature data available.")

    def save_model_weights(self):
        if self.engine.save_model("model_artifact.joblib"):
            QMessageBox.information(self, "Export Saved", "Model weights successfully exported to model_artifact.joblib")
        else:
            QMessageBox.warning(self, "Export Warning", "Model is not yet trained.")

    def load_model_weights(self):
        if self.engine.load_model("model_artifact.joblib"):
            self.update_model_info_label()
            QMessageBox.information(self, "Import Successful", "Model weights successfully loaded.")
        else:
            QMessageBox.warning(self, "Import Failed", "model_artifact.joblib file not found.")
