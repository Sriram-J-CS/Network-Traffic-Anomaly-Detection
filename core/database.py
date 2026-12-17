import sqlite3
import os
import json
import time
from datetime import datetime

class DatabaseManager:
    def __init__(self, db_path="traffic_logs.db"):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Traffic metrics table (time-series sliding window aggregates)
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS traffic_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                datetime_str TEXT,
                packets_per_sec REAL,
                bytes_per_sec REAL,
                tcp_count INTEGER,
                udp_count INTEGER,
                icmp_count INTEGER,
                other_count INTEGER,
                syn_count INTEGER,
                avg_packet_size REAL,
                entropy REAL,
                anomaly_score REAL,
                is_anomaly INTEGER
            )
            """)

            # Detailed alerts table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                datetime_str TEXT,
                severity TEXT,
                attack_type TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                threat_score REAL,
                details TEXT,
                mitigation_status TEXT DEFAULT 'Pending'
            )
            """)

            # Flow tracking log table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS ip_flows (
                flow_id TEXT PRIMARY KEY,
                src_ip TEXT,
                dst_ip TEXT,
                protocol TEXT,
                total_packets INTEGER,
                total_bytes INTEGER,
                start_time REAL,
                last_seen REAL,
                threat_flag INTEGER DEFAULT 0
            )
            """)

            # Blocked IP Blacklist
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                blocked_at TEXT,
                auto_blocked INTEGER DEFAULT 1
            )
            """)
            conn.commit()

    def log_metric(self, metric_data):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO traffic_metrics (
                timestamp, datetime_str, packets_per_sec, bytes_per_sec,
                tcp_count, udp_count, icmp_count, other_count, syn_count,
                avg_packet_size, entropy, anomaly_score, is_anomaly
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                metric_data.get('timestamp', time.time()),
                metric_data.get('datetime_str', datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                metric_data.get('packets_per_sec', 0.0),
                metric_data.get('bytes_per_sec', 0.0),
                metric_data.get('tcp_count', 0),
                metric_data.get('udp_count', 0),
                metric_data.get('icmp_count', 0),
                metric_data.get('other_count', 0),
                metric_data.get('syn_count', 0),
                metric_data.get('avg_packet_size', 0.0),
                metric_data.get('entropy', 0.0),
                metric_data.get('anomaly_score', 0.0),
                1 if metric_data.get('is_anomaly', False) else 0
            ))
            conn.commit()

    def log_alert(self, alert_data):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO alerts (
                timestamp, datetime_str, severity, attack_type,
                src_ip, dst_ip, src_port, dst_port, protocol,
                threat_score, details, mitigation_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_data.get('timestamp', time.time()),
                alert_data.get('datetime_str', datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                alert_data.get('severity', 'Medium'),
                alert_data.get('attack_type', 'Anomaly'),
                alert_data.get('src_ip', '0.0.0.0'),
                alert_data.get('dst_ip', '0.0.0.0'),
                alert_data.get('src_port', 0),
                alert_data.get('dst_port', 0),
                alert_data.get('protocol', 'TCP'),
                alert_data.get('threat_score', 0.5),
                alert_data.get('details', ''),
                alert_data.get('mitigation_status', 'Pending')
            ))
            conn.commit()

    def get_recent_metrics(self, limit=100):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM traffic_metrics ORDER BY id DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            return [dict(r) for r in reversed(rows)]

    def get_recent_alerts(self, limit=100, severity=None):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if severity and severity != "All":
                cursor.execute("SELECT * FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT ?", (severity, limit))
            else:
                cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            return [dict(r) for r in rows]

    def update_alert_mitigation(self, alert_id, status):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE alerts SET mitigation_status = ? WHERE id = ?", (status, alert_id))
            conn.commit()

    def block_ip(self, ip, reason="Anomaly Mitigation"):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO blocked_ips (ip, reason, blocked_at, auto_blocked)
            VALUES (?, ?, ?, 1)
            """, (ip, reason, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit()

    def get_blocked_ips(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC")
            return [dict(r) for r in cursor.fetchall()]

    def unblock_ip(self, ip):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
            conn.commit()

    def get_summary_stats(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) as total_alerts FROM alerts")
            total_alerts = cursor.fetchone()['total_alerts']
            cursor.execute("SELECT COUNT(*) as critical_alerts FROM alerts WHERE severity = 'Critical'")
            critical_alerts = cursor.fetchone()['critical_alerts']
            cursor.execute("SELECT COUNT(*) as blocked_count FROM blocked_ips")
            blocked_count = cursor.fetchone()['blocked_count']
            cursor.execute("SELECT AVG(packets_per_sec) as avg_pps, AVG(bytes_per_sec) as avg_bps FROM traffic_metrics")
            row = cursor.fetchone()
            avg_pps = row['avg_pps'] or 0.0
            avg_bps = row['avg_bps'] or 0.0
            return {
                'total_alerts': total_alerts,
                'critical_alerts': critical_alerts,
                'blocked_count': blocked_count,
                'avg_pps': round(avg_pps, 1),
                'avg_kbps': round((avg_bps * 8) / 1000.0, 1)
            }
