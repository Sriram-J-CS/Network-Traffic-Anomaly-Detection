import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler

class AnomalyDetectionEngine:
    """Enterprise Machine Learning Anomaly Detection & Threat Signature Heuristic Engine."""
    def __init__(self, config=None):
        self.config = config or {}
        self.algorithm = self.config.get("active_algorithm", "IsolationForest")
        self.contamination = float(self.config.get("contamination", 0.08))
        self.n_estimators = int(self.config.get("n_estimators", 100))
        self.z_threshold = float(self.config.get("z_score_threshold", 3.0))

        # Model instance & scaler
        self.scaler = StandardScaler()
        self.model = None
        self.is_trained = False

        # Historical metrics baseline for online Z-score tracking
        self.history_vectors = []
        self.history_max = 500

        # Initialize default pretrained baseline model
        self._init_default_model()

    def _init_default_model(self):
        """Build initial baseline model with synthetic normal network parameters."""
        # Generate baseline normal telemetry sample
        np.random.seed(42)
        normal_pps = np.random.normal(loc=30, scale=10, size=300).clip(5, 100)
        normal_bps = normal_pps * np.random.normal(loc=500, scale=100, size=300).clip(100, 1500)
        normal_avg_size = normal_bps / normal_pps
        normal_entropy = np.random.normal(loc=3.5, scale=0.5, size=300).clip(1.0, 5.5)
        normal_syn_ratio = np.random.normal(loc=0.1, scale=0.05, size=300).clip(0.0, 0.3)
        normal_src_ips = np.random.normal(loc=5, scale=2, size=300).clip(1, 15)
        normal_dst_ports = np.random.normal(loc=4, scale=1.5, size=300).clip(1, 10)
        normal_tcp_ratio = np.random.normal(loc=0.75, scale=0.1, size=300).clip(0.4, 0.95)

        X_normal = np.column_stack([
            normal_pps, normal_bps, normal_avg_size, normal_entropy,
            normal_syn_ratio, normal_src_ips, normal_dst_ports, normal_tcp_ratio
        ])

        self.fit_model(X_normal, algorithm=self.algorithm)

    def fit_model(self, X, algorithm=None):
        """Train or update ML model algorithm on feature matrix X."""
        if algorithm:
            self.algorithm = algorithm

        X = np.array(X)
        if len(X) < 10:
            return False

        X_scaled = self.scaler.fit_transform(X)

        if self.algorithm == "IsolationForest":
            self.model = IsolationForest(
                n_estimators=self.n_estimators,
                contamination=self.contamination,
                random_state=42
            )
            self.model.fit(X_scaled)

        elif self.algorithm == "OneClassSVM":
            self.model = OneClassSVM(
                nu=self.contamination,
                kernel='rbf',
                gamma='scale'
            )
            self.model.fit(X_scaled)

        elif self.algorithm == "LocalOutlierFactor":
            self.model = LocalOutlierFactor(
                n_neighbors=min(20, len(X) - 1),
                contamination=self.contamination,
                novelty=True
            )
            self.model.fit(X_scaled)

        self.is_trained = True
        return True

    def predict_anomaly(self, feature_dict):
        """
        Evaluate sliding window feature vector.
        Returns: (is_anomaly: bool, anomaly_score: float, detected_threats: list)
        """
        vec = feature_dict.get('feature_vector', [0.0]*8)
        self.history_vectors.append(vec)
        if len(self.history_vectors) > self.history_max:
            self.history_vectors.pop(0)

        # 1. Rule-based Heuristic Threat Signatures
        signature_threats = self._evaluate_signatures(feature_dict)

        # 2. Machine Learning Model Scoring
        ml_score = 0.0
        is_ml_anomaly = False

        if self.is_trained and self.model is not None:
            try:
                vec_scaled = self.scaler.transform([vec])
                if hasattr(self.model, "score_samples"):
                    # Score samples returns higher for normal, lower for anomaly
                    raw_score = self.model.score_samples(vec_scaled)[0]
                    # Map to 0.0 - 1.0 anomaly index
                    ml_score = float(1.0 / (1.0 + np.exp(raw_score)))
                elif hasattr(self.model, "decision_function"):
                    dec = self.model.decision_function(vec_scaled)[0]
                    ml_score = float(1.0 / (1.0 + np.exp(dec)))
                else:
                    ml_score = 0.5

                pred = self.model.predict(vec_scaled)[0]
                is_ml_anomaly = (pred == -1)
            except Exception:
                ml_score = 0.0
                is_ml_anomaly = False

        # 3. Statistical Z-Score Outlier Check
        is_z_anomaly = False
        if len(self.history_vectors) >= 20:
            hist_arr = np.array(self.history_vectors)
            mean_pps = np.mean(hist_arr[:, 0])
            std_pps = np.std(hist_arr[:, 0]) + 1e-5
            z_score = abs(vec[0] - mean_pps) / std_pps
            if z_score > self.z_threshold:
                is_z_anomaly = True

        # Combine results
        is_anomaly = bool(is_ml_anomaly or is_z_anomaly or (len(signature_threats) > 0))
        final_threat_score = max(ml_score, 0.95 if signature_threats else 0.0)

        return is_anomaly, round(final_threat_score, 3), signature_threats

    def _evaluate_signatures(self, metrics):
        """Rule-based Heuristic Threat Classifier."""
        threats = []
        pps = metrics.get('packets_per_sec', 0)
        syn_ratio = metrics.get('syn_ratio', 0)
        unique_ports = metrics.get('unique_dst_ports', 0)
        unique_src_ips = metrics.get('unique_src_ips', 0)
        entropy = metrics.get('entropy', 0)
        packets = metrics.get('packet_list', [])

        # DDoS Signature
        if pps > 200 and unique_src_ips > 15:
            threats.append({
                'attack_type': 'DDoS Volumetric Attack',
                'severity': 'Critical',
                'details': f'High volumetric stream: {pps} pps across {unique_src_ips} source IPs.'
            })

        # TCP SYN Flood
        if pps > 100 and syn_ratio > 0.75:
            threats.append({
                'attack_type': 'TCP SYN Flood',
                'severity': 'Critical',
                'details': f'Abnormal SYN handshake ratio ({syn_ratio*100:.1f}%) at {pps} pps.'
            })

        # Reconnaissance Port Scanning
        if unique_ports > 15:
            attacker_ip = packets[0].src_ip if packets else "Unknown"
            threats.append({
                'attack_type': 'Port Scanning / Recon',
                'severity': 'High',
                'details': f'Single origin probing {unique_ports} unique target ports in window.'
            })

        # High Entropy Data Exfiltration
        if entropy > 7.2 and metrics.get('bytes_per_sec', 0) > 10000:
            threats.append({
                'attack_type': 'Data Exfiltration (High Entropy)',
                'severity': 'High',
                'details': f'Encrypted payload exfiltration detected with entropy {entropy}.'
            })

        return threats

    def save_model(self, filepath="model_artifact.joblib"):
        """Export trained model artifact."""
        if not self.is_trained:
            return False
        data = {
            'model': self.model,
            'scaler': self.scaler,
            'algorithm': self.algorithm,
            'contamination': self.contamination
        }
        joblib.dump(data, filepath)
        return True

    def load_model(self, filepath="model_artifact.joblib"):
        """Import model artifact."""
        if not os.path.exists(filepath):
            return False
        data = joblib.load(filepath)
        self.model = data.get('model')
        self.scaler = data.get('scaler')
        self.algorithm = data.get('algorithm', self.algorithm)
        self.contamination = data.get('contamination', self.contamination)
        self.is_trained = True
        return True
