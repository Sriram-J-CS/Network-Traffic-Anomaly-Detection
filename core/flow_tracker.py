import time

class FlowTracker:
    """Tracks active IP-to-IP network flows, bandwidth consumption, and host metrics."""
    def __init__(self):
        self.flows = {} # (src_ip, dst_ip, protocol) -> flow_info dict
        self.ip_stats = {} # ip -> {sent_bytes, rcvd_bytes, sent_pkts, rcvd_pkts, ports_contacted}

    def update_with_packet(self, pkt):
        key = (pkt.src_ip, pkt.dst_ip, pkt.protocol)
        now = pkt.timestamp

        if key not in self.flows:
            self.flows[key] = {
                'src_ip': pkt.src_ip,
                'dst_ip': pkt.dst_ip,
                'protocol': pkt.protocol,
                'total_packets': 0,
                'total_bytes': 0,
                'start_time': now,
                'last_seen': now,
                'dst_ports': set()
            }

        flow = self.flows[key]
        flow['total_packets'] += 1
        flow['total_bytes'] += pkt.length
        flow['last_seen'] = now
        if pkt.dst_port > 0:
            flow['dst_ports'].add(pkt.dst_port)

        # Update per-IP telemetry
        for ip, is_src in [(pkt.src_ip, True), (pkt.dst_ip, False)]:
            if ip not in self.ip_stats:
                self.ip_stats[ip] = {
                    'sent_bytes': 0, 'rcvd_bytes': 0,
                    'sent_pkts': 0, 'rcvd_pkts': 0,
                    'dst_ports': set(), 'peers': set()
                }
            st = self.ip_stats[ip]
            if is_src:
                st['sent_bytes'] += pkt.length
                st['sent_pkts'] += 1
                st['peers'].add(pkt.dst_ip)
                if pkt.dst_port > 0:
                    st['dst_ports'].add(pkt.dst_port)
            else:
                st['rcvd_bytes'] += pkt.length
                st['rcvd_pkts'] += 1
                st['peers'].add(pkt.src_ip)

    def get_top_talkers(self, n=5):
        sorted_ips = sorted(
            self.ip_stats.items(),
            key=lambda x: (x[1]['sent_bytes'] + x[1]['rcvd_bytes']),
            reverse=True
        )
        result = []
        for ip, data in sorted_ips[:n]:
            total_bytes = data['sent_bytes'] + data['rcvd_bytes']
            total_pkts = data['sent_pkts'] + data['rcvd_pkts']
            result.append({
                'ip': ip,
                'total_kb': round(total_bytes / 1024.0, 1),
                'total_pkts': total_pkts,
                'unique_peers': len(data['peers']),
                'unique_ports': len(data['dst_ports'])
            })
        return result

    def get_active_flows(self, limit=50):
        sorted_flows = sorted(self.flows.values(), key=lambda f: f['last_seen'], reverse=True)
        out = []
        for f in sorted_flows[:limit]:
            item = dict(f)
            item['dst_ports_count'] = len(f['dst_ports'])
            item['kb'] = round(f['total_bytes'] / 1024.0, 1)
            out.append(item)
        return out
