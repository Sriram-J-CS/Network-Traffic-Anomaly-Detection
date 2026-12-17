import time
import random
import threading
import queue
import math
from datetime import datetime

# Attempt scapy import safely
HAS_SCAPY = False
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, get_working_ifaces
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

class PacketData:
    """Standardized internal representation of network packet metadata."""
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol, length, flags="", payload_entropy=0.0, timestamp=None):
        self.timestamp = timestamp or time.time()
        self.datetime_str = datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S")
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol.upper()
        self.length = length
        self.flags = flags
        self.payload_entropy = payload_entropy

    def to_dict(self):
        return {
            'timestamp': self.timestamp,
            'datetime_str': self.datetime_str,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'length': self.length,
            'flags': self.flags,
            'payload_entropy': self.payload_entropy
        }


def calculate_entropy(data_bytes):
    """Calculate Shannon Entropy of payload bytes."""
    if not data_bytes:
        return 0.0
    entropy = 0.0
    length = len(data_bytes)
    freq = {}
    for b in data_bytes:
        freq[b] = freq.get(b, 0) + 1
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


class SyntheticTrafficGenerator(threading.Thread):
    """Generates realistic enterprise network traffic mixed with attack vectors."""
    def __init__(self, packet_queue, interval_ms=100):
        super().__init__(daemon=True)
        self.packet_queue = packet_queue
        self.interval_sec = interval_ms / 1000.0
        self.running = False

        # Active simulation attack state
        self.active_attack = None  # None, 'ddos', 'port_scan', 'syn_flood', 'exfiltration'
        self.attack_start_time = 0
        self.attack_duration = 10  # sec

        # Subnets & Normal IP pools
        self.internal_ips = [f"192.168.1.{i}" for i in range(10, 50)]
        self.external_ips = [
            "8.8.8.8", "1.1.1.1", "142.250.190.46", "13.107.21.200",
            "104.16.249.249", "185.199.108.153", "52.84.125.33"
        ]
        self.common_ports = [80, 443, 53, 22, 445, 8080, 3389, 123]

    def trigger_attack(self, attack_type, duration=10):
        self.active_attack = attack_type
        self.attack_start_time = time.time()
        self.attack_duration = duration

    def stop_attack(self):
        self.active_attack = None

    def run(self):
        self.running = True
        attacker_ip = "45.142.120.10"
        scan_port_idx = 1
        exfil_ip = "198.51.100.77"

        while self.running:
            now = time.time()
            # Check attack timeout
            if self.active_attack and (now - self.attack_start_time > self.attack_duration):
                self.active_attack = None

            packets_to_generate = 1

            if self.active_attack == 'ddos':
                # Generate high-volume distributed requests
                packets_to_generate = random.randint(25, 45)
                for _ in range(packets_to_generate):
                    bot_ip = f"185.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
                    pkt = PacketData(
                        src_ip=bot_ip,
                        dst_ip="192.168.1.10", # Target Web Server
                        src_port=random.randint(1024, 65535),
                        dst_port=80,
                        protocol="TCP",
                        length=random.randint(64, 128),
                        flags="S",
                        payload_entropy=random.uniform(1.2, 3.0)
                    )
                    self.packet_queue.put(pkt)

            elif self.active_attack == 'syn_flood':
                packets_to_generate = random.randint(30, 50)
                for _ in range(packets_to_generate):
                    spoofed_ip = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
                    pkt = PacketData(
                        src_ip=spoofed_ip,
                        dst_ip="192.168.1.15",
                        src_port=random.randint(1024, 65535),
                        dst_port=443,
                        protocol="TCP",
                        length=54,
                        flags="S",
                        payload_entropy=0.5
                    )
                    self.packet_queue.put(pkt)

            elif self.active_attack == 'port_scan':
                packets_to_generate = random.randint(10, 20)
                target_ip = "192.168.1.20"
                for _ in range(packets_to_generate):
                    scan_port_idx = (scan_port_idx + 1) % 65000 + 1
                    pkt = PacketData(
                        src_ip=attacker_ip,
                        dst_ip=target_ip,
                        src_port=random.randint(40000, 60000),
                        dst_port=scan_port_idx,
                        protocol="TCP",
                        length=60,
                        flags="S",
                        payload_entropy=1.0
                    )
                    self.packet_queue.put(pkt)

            elif self.active_attack == 'exfiltration':
                packets_to_generate = random.randint(5, 12)
                for _ in range(packets_to_generate):
                    pkt = PacketData(
                        src_ip="192.168.1.12", # Internal host leaking data
                        dst_ip=exfil_ip,
                        src_port=random.randint(1024, 65535),
                        dst_port=443,
                        protocol="TCP",
                        length=random.randint(1200, 1500), # Large encrypted payloads
                        flags="PA",
                        payload_entropy=random.uniform(7.5, 7.99) # High entropy encrypted exfil
                    )
                    self.packet_queue.put(pkt)

            else:
                # Normal baseline traffic simulation
                packets_to_generate = random.randint(2, 6)
                for _ in range(packets_to_generate):
                    is_outbound = random.choice([True, False])
                    if is_outbound:
                        src = random.choice(self.internal_ips)
                        dst = random.choice(self.external_ips)
                    else:
                        src = random.choice(self.external_ips)
                        dst = random.choice(self.internal_ips)

                    proto = random.choices(["TCP", "UDP", "ICMP", "DNS"], weights=[70, 20, 5, 5])[0]
                    port = random.choice(self.common_ports) if proto in ["TCP", "UDP"] else 0
                    flags = "A" if proto == "TCP" and random.random() > 0.15 else ("S" if proto == "TCP" else "")
                    
                    pkt = PacketData(
                        src_ip=src,
                        dst_ip=dst,
                        src_port=random.randint(1024, 65535) if is_outbound else port,
                        dst_port=port if is_outbound else random.randint(1024, 65535),
                        protocol=proto,
                        length=random.randint(64, 1420),
                        flags=flags,
                        payload_entropy=random.uniform(2.5, 5.5)
                    )
                    self.packet_queue.put(pkt)

            time.sleep(self.interval_sec)

    def stop(self):
        self.running = False


class RealPacketSniffer(threading.Thread):
    """Scapy-based live network interface sniffer."""
    def __init__(self, packet_queue, interface=None):
        super().__init__(daemon=True)
        self.packet_queue = packet_queue
        self.interface = interface
        self.running = False

    def run(self):
        if not HAS_SCAPY:
            return
        self.running = True

        def _process_packet(scapy_pkt):
            if not self.running:
                return
            try:
                if IP in scapy_pkt:
                    ip_layer = scapy_pkt[IP]
                    src_ip = ip_layer.src
                    dst_ip = ip_layer.dst
                    length = len(scapy_pkt)

                    protocol = "OTHER"
                    src_port = 0
                    dst_port = 0
                    flags = ""
                    entropy = 0.0

                    if TCP in scapy_pkt:
                        protocol = "TCP"
                        src_port = scapy_pkt[TCP].sport
                        dst_port = scapy_pkt[TCP].dport
                        flags = str(scapy_pkt[TCP].flags)
                    elif UDP in scapy_pkt:
                        protocol = "UDP"
                        src_port = scapy_pkt[UDP].sport
                        dst_port = scapy_pkt[UDP].dport
                        if dst_port == 53 or src_port == 53:
                            protocol = "DNS"
                    elif ICMP in scapy_pkt:
                        protocol = "ICMP"

                    if Raw in scapy_pkt:
                        payload = scapy_pkt[Raw].load
                        entropy = calculate_entropy(payload)

                    pkt_obj = PacketData(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=protocol,
                        length=length,
                        flags=flags,
                        payload_entropy=entropy
                    )
                    self.packet_queue.put(pkt_obj)
            except Exception:
                pass

        try:
            kwargs = {
                'prn': _process_packet,
                'store': 0,
                'stop_filter': lambda _: not self.running,
            }
            if self.interface and self.interface != "auto":
                kwargs['iface'] = self.interface
            sniff(**kwargs)
        except Exception as e:
            print(f"[RealPacketSniffer] Error: {e}")

    def stop(self):
        self.running = False


class NetworkCaptureController:
    """Unified controller providing simple interface to switch modes & handle packet streams."""
    def __init__(self, mode="synthetic", interface="auto"):
        self.mode = mode
        self.interface = interface
        self.packet_queue = queue.Queue(maxsize=5000)
        self.worker = None

    def start(self):
        self.stop()
        if self.mode == "real" and HAS_SCAPY:
            self.worker = RealPacketSniffer(self.packet_queue, self.interface)
        else:
            self.worker = SyntheticTrafficGenerator(self.packet_queue)
        self.worker.start()

    def stop(self):
        if self.worker and self.worker.is_alive():
            self.worker.stop()
            self.worker = None

    def trigger_attack_scenario(self, attack_name):
        if isinstance(self.worker, SyntheticTrafficGenerator):
            self.worker.trigger_attack(attack_name)

    def get_packets(self, max_count=50):
        packets = []
        while not self.packet_queue.empty() and len(packets) < max_count:
            try:
                packets.append(self.packet_queue.get_nowait())
            except queue.Empty:
                break
        return packets
