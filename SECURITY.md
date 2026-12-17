# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |

## Responsible & Authorized Use Notice

**NetSentinel AI** is built strictly for **defensive network monitoring, SOC education, research, and authorized security testing**.

- Only enable **Real Network Interface Sniffing (`scapy`)** on networks and hosts where you hold explicit administrative authorization.
- Never commit live packet captures (`.pcap`, `.pcapng`), local telemetry databases (`traffic_logs.db`), or exported alert reports (`security_alerts_report.csv`) containing private IP addresses or sensitive payloads to public repositories.
- Synthetic attack triggers (`DDoS`, `Port Scan`, `SYN Flood`, `Exfiltration`) operate purely inside the local in-memory `SyntheticTrafficGenerator` queue and never transmit packets onto external networks.

## Reporting a Vulnerability

If you discover a security vulnerability in this project (for example, unsafe deserialization, PCAP parsing crashes, or dependency issues), please report it responsibly instead of opening a public exploit issue:

1. **Email:** `sriramworkspace0107@gmail.com` with subject `[SECURITY] Network-Traffic-Anomaly-Detection`
2. **Include:**
   - A clear description of the vulnerability and affected file/module
   - Steps to reproduce or a minimal proof-of-concept
   - Potential impact and suggested remediation (if known)

Reports will be acknowledged promptly and addressed as soon as possible.
