import time
import numpy as np

from core.anomaly_engine import AnomalyDetectionEngine
from core.database import DatabaseManager
from core.feature_extractor import FeatureExtractor
from core.flow_tracker import FlowTracker
from core.packet_sniffer import (
    NetworkCaptureController,
    PacketData,
    calculate_entropy,
)


def test_calculate_entropy_ranges():
    assert calculate_entropy(b"") == 0.0
    assert calculate_entropy(b"A" * 64) == 0.0
    random_like = bytes(range(256))
    assert calculate_entropy(random_like) == 8.0


def test_feature_extractor_empty_and_populated():
    extractor = FeatureExtractor(window_sec=5)
    empty_metrics = extractor.extract_features(current_time=1000.0)
    assert empty_metrics["packets_per_sec"] == 0.0
    assert empty_metrics["feature_vector"] == [0.0] * 8

    now = 1000.0
    extractor.add_packet(
        PacketData("192.168.1.10", "8.8.8.8", 51000, 443, "TCP", 500, flags="S", payload_entropy=3.2, timestamp=now - 1)
    )
    extractor.add_packet(
        PacketData("192.168.1.11", "1.1.1.1", 51001, 53, "UDP", 250, flags="", payload_entropy=4.0, timestamp=now)
    )
    metrics = extractor.extract_features(current_time=now)

    assert metrics["tcp_count"] == 1
    assert metrics["udp_count"] == 1
    assert metrics["syn_count"] == 1
    assert metrics["unique_src_ips"] == 2
    assert metrics["unique_dst_ports"] == 2
    assert len(metrics["feature_vector"]) == 8


def test_anomaly_engine_algorithms_and_signatures(tmp_path):
    for algo in ("IsolationForest", "LocalOutlierFactor", "OneClassSVM"):
        engine = AnomalyDetectionEngine({"active_algorithm": algo, "contamination": 0.08})
        assert engine.is_trained is True

        normal_features = {
            "packets_per_sec": 30.0,
            "bytes_per_sec": 15000.0,
            "syn_ratio": 0.1,
            "unique_dst_ports": 3,
            "unique_src_ips": 4,
            "entropy": 3.4,
            "feature_vector": [30.0, 15000.0, 500.0, 3.4, 0.1, 4.0, 3.0, 0.75],
            "packet_list": [],
        }
        is_anom, score, threats = engine.predict_anomaly(normal_features)
        assert isinstance(is_anom, bool)
        assert 0.0 <= score <= 1.0
        assert threats == []

    # Verify signature triggers for DDoS & Port Scan
    engine = AnomalyDetectionEngine()
    attack_pkt = PacketData("45.142.120.10", "192.168.1.10", 40000, 80, "TCP", 64, flags="S", payload_entropy=2.0)
    attack_features = {
        "packets_per_sec": 350.0,
        "bytes_per_sec": 22400.0,
        "syn_ratio": 0.9,
        "unique_dst_ports": 25,
        "unique_src_ips": 30,
        "entropy": 2.0,
        "feature_vector": [350.0, 22400.0, 64.0, 2.0, 0.9, 30.0, 25.0, 1.0],
        "packet_list": [attack_pkt],
    }
    is_anom, score, threats = engine.predict_anomaly(attack_features)
    assert is_anom is True
    assert score >= 0.95
    attack_names = {t["attack_type"] for t in threats}
    assert "DDoS Volumetric Attack" in attack_names
    assert "TCP SYN Flood" in attack_names
    assert "Port Scanning / Recon" in attack_names

    # Verify model persistence round-trip
    artifact = tmp_path / "test_model.joblib"
    assert engine.save_model(str(artifact)) is True
    reloaded = AnomalyDetectionEngine()
    assert reloaded.load_model(str(artifact)) is True
    assert reloaded.algorithm == engine.algorithm


def test_flow_tracker_and_database(tmp_path):
    tracker = FlowTracker()
    pkt = PacketData("192.168.1.12", "198.51.100.77", 55000, 443, "TCP", 1400, flags="PA", payload_entropy=7.6)
    tracker.update_with_packet(pkt)

    talkers = tracker.get_top_talkers(n=5)
    assert len(talkers) == 2
    assert talkers[0]["total_pkts"] == 1

    flows = tracker.get_active_flows(limit=10)
    assert len(flows) == 1
    assert flows[0]["protocol"] == "TCP"

    db_file = tmp_path / "test_traffic.db"
    db = DatabaseManager(str(db_file))
    db.log_metric({"packets_per_sec": 25.0, "bytes_per_sec": 12000.0, "tcp_count": 5, "is_anomaly": False})
    db.log_alert(
        {
            "severity": "Critical",
            "attack_type": "TCP SYN Flood",
            "src_ip": "10.0.0.99",
            "dst_ip": "192.168.1.15",
            "src_port": 12345,
            "dst_port": 443,
            "protocol": "TCP",
            "threat_score": 0.98,
            "details": "Test alert",
        }
    )
    db.block_ip("10.0.0.99", reason="Unit test block")

    stats = db.get_summary_stats()
    assert stats["total_alerts"] == 1
    assert stats["critical_alerts"] == 1
    assert stats["blocked_count"] == 1

    alerts = db.get_recent_alerts(limit=10)
    db.update_alert_mitigation(alerts[0]["id"], "Mitigated")
    assert db.get_recent_alerts(limit=10)[0]["mitigation_status"] == "Mitigated"

    db.unblock_ip("10.0.0.99")
    assert db.get_blocked_ips() == []


def test_synthetic_capture_controller():
    controller = NetworkCaptureController(mode="synthetic")
    controller.start()
    time.sleep(0.35)
    packets = controller.get_packets(max_count=20)
    controller.stop()
    assert len(packets) > 0
