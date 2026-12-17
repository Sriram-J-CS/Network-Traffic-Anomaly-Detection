import time
import numpy as np

class FeatureExtractor:
    """Calculates sliding window metrics and converts packet stream to feature vectors for ML models."""
    def __init__(self, window_sec=5):
        self.window_sec = window_sec
        self.packet_buffer = []

    def add_packet(self, packet_obj):
        self.packet_buffer.append(packet_obj)

    def extract_features(self, current_time=None):
        if current_time is None:
            current_time = time.time()

        # Clean old packets outside sliding window
        cutoff = current_time - self.window_sec
        self.packet_buffer = [p for p in self.packet_buffer if p.timestamp >= cutoff]

        total_packets = len(self.packet_buffer)
        if total_packets == 0:
            return {
                'timestamp': current_time,
                'packets_per_sec': 0.0,
                'bytes_per_sec': 0.0,
                'tcp_count': 0,
                'udp_count': 0,
                'icmp_count': 0,
                'other_count': 0,
                'syn_count': 0,
                'avg_packet_size': 0.0,
                'entropy': 0.0,
                'unique_src_ips': 0,
                'unique_dst_ips': 0,
                'unique_dst_ports': 0,
                'syn_ratio': 0.0,
                'feature_vector': [0.0] * 8,
                'packet_list': []
            }

        duration = max(1.0, float(self.window_sec))
        pps = total_packets / duration
        total_bytes = sum(p.length for p in self.packet_buffer)
        bps = total_bytes / duration

        tcp_cnt = sum(1 for p in self.packet_buffer if p.protocol == 'TCP')
        udp_cnt = sum(1 for p in self.packet_buffer if p.protocol == 'UDP')
        icmp_cnt = sum(1 for p in self.packet_buffer if p.protocol == 'ICMP')
        other_cnt = total_packets - (tcp_cnt + udp_cnt + icmp_cnt)
        syn_cnt = sum(1 for p in self.packet_buffer if 'S' in p.flags)

        avg_pkt_size = total_bytes / float(total_packets)
        avg_entropy = float(np.mean([p.payload_entropy for p in self.packet_buffer])) if total_packets > 0 else 0.0

        unique_src_ips = len(set(p.src_ip for p in self.packet_buffer))
        unique_dst_ips = len(set(p.dst_ip for p in self.packet_buffer))
        unique_dst_ports = len(set(p.dst_port for p in self.packet_buffer if p.dst_port > 0))

        syn_ratio = (syn_cnt / float(tcp_cnt)) if tcp_cnt > 0 else 0.0

        # Feature Vector for ML Models:
        # [pps, bps, avg_pkt_size, avg_entropy, syn_ratio, unique_src_ips, unique_dst_ports, tcp_ratio]
        tcp_ratio = (tcp_cnt / float(total_packets))
        feature_vector = [
            float(pps),
            float(bps),
            float(avg_pkt_size),
            float(avg_entropy),
            float(syn_ratio),
            float(unique_src_ips),
            float(unique_dst_ports),
            float(tcp_ratio)
        ]

        return {
            'timestamp': current_time,
            'packets_per_sec': round(pps, 2),
            'bytes_per_sec': round(bps, 2),
            'tcp_count': tcp_cnt,
            'udp_count': udp_cnt,
            'icmp_count': icmp_cnt,
            'other_count': other_cnt,
            'syn_count': syn_cnt,
            'avg_packet_size': round(avg_pkt_size, 2),
            'entropy': round(avg_entropy, 3),
            'unique_src_ips': unique_src_ips,
            'unique_dst_ips': unique_dst_ips,
            'unique_dst_ports': unique_dst_ports,
            'syn_ratio': round(syn_ratio, 3),
            'feature_vector': feature_vector,
            'packet_list': list(self.packet_buffer)
        }
