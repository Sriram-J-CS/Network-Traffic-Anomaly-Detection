<div align="center">

# NetSentinel AI

### Real-Time Network Traffic Anomaly & Threat Detection System

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![PyQt6](https://img.shields.io/badge/UI-PyQt6%20SOC%20Console-41CD52?style=for-the-badge&logo=qt&logoColor=white)](https://www.riverbankcomputing.com/software/pyqt/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Scikit--Learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Scapy](https://img.shields.io/badge/Packets-Scapy-00FF9C?style=for-the-badge)](https://scapy.net/)
[![CI](https://github.com/Sriram-J-CS/Network-Traffic-Anomaly-Detection/actions/workflows/ci.yml/badge.svg)](https://github.com/Sriram-J-CS/Network-Traffic-Anomaly-Detection/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00FF9C?style=for-the-badge)](LICENSE)

**A real-time Security Operations Center (SOC) desktop platform combining unsupervised Machine Learning, statistical Z-Score baseline drift analysis, heuristic cyber-threat signatures, stateful flow analytics, and offline PCAP forensics.**

[Features](#-key-capabilities) · [Architecture](#-system-architecture) · [Setup From Scratch](#-getting-started-from-scratch) · [User Guide](#-complete-usage-guide) · [Detection Engine](#-detection-engineering--ml-pipeline) · [Security Policy](SECURITY.md)

</div>

---

## Overview

**NetSentinel AI** monitors network traffic in real time, aggregates packet streams over a configurable sliding time window, and evaluates each telemetry window through a **three-layer hybrid detection engine**:

1. **Unsupervised Machine Learning** — `IsolationForest`, `LocalOutlierFactor` (novelty mode), and `OneClassSVM` trained on an 8-dimensional network telemetry feature vector.
2. **Statistical Baseline Drift** — Rolling Z-Score outlier detection on packet rates (`pps`) over historical sliding windows.
3. **Rule-Based Heuristic Threat Signatures** — Deterministic classifiers targeting volumetric DDoS floods, TCP SYN floods, port-scanning reconnaissance, and high-entropy data exfiltration.

It ships with both a **Synthetic Traffic & Attack Simulator** (works out of the box on Windows, Linux, and macOS with zero driver setup) and a **Live Network Interface Sniffer** powered by `scapy`.

---

## Key Capabilities

| Module | Capabilities |
| :--- | :--- |
| **Dual Capture Ingestion** | Switch seamlessly between the built-in **Synthetic Traffic Generator** (with one-click attack injection) and **Real Interface Sniffing** (`scapy`) on Ethernet, Wi-Fi, or Loopback. |
| **Hybrid Threat Engine** | Combines `IsolationForest` / `LocalOutlierFactor` / `OneClassSVM` + Statistical Z-Score (`3.0σ`) + Heuristic Signatures mapped to MITRE ATT&CK techniques. |
| **SOC Telemetry Dashboard** | Live PPS & Bandwidth KPI cards, dual-axis Matplotlib timeline (PPS vs. Anomaly Threat Index), protocol breakdown pie chart, and live security event feed. |
| **Alert & Mitigation Center** | Filter alerts by severity (`Critical`, `High`, `Medium`, `Low`), search by IP/protocol/attack type, inspect diagnostic payloads, blacklist source IPs, mark mitigated, and export CSV audit logs. |
| **ML Model Studio** | Switch algorithms live, tune `contamination` and `n_estimators`, retrain on captured sliding-window telemetry, and export/import `.joblib` model artifacts. |
| **Stateful Flow Analytics** | Track Top Consuming Talker Hosts (sent/received KB, packet counts, peer cardinality) and the Active Stateful IP Connections Matrix. |
| **Offline PCAP Forensics** | Load `.pcap` / `.pcapng` captures in the PCAP Inspector to compute per-packet Shannon payload entropy and flag high-entropy or oversized anomalous frames. |
| **SQLite Audit Persistence** | Persists time-series metrics, security alerts, IP flows, and blocked host blacklists locally in `traffic_logs.db` with executive `.txt` audit report generation. |

---

## System Architecture

```mermaid
flowchart LR
    subgraph Ingestion ["1. Packet Ingestion"]
        SIM["SyntheticTrafficGenerator<br/>(Normal + Attack Scenarios)"]
        SNIFF["RealPacketSniffer<br/>(Scapy Live Interface)"]
    end

    subgraph Core ["2. Core Telemetry & Detection Pipeline"]
        FE["FeatureExtractor<br/>(5s Sliding Window -> 8D Vector)"]
        FT["FlowTracker<br/>(Top Talkers & IP Flows)"]
        AE["AnomalyDetectionEngine<br/>(ML + Z-Score + Signatures)"]
    end

    subgraph Persistence ["3. Persistence & Artifacts"]
        DB[("SQLite Database<br/>traffic_logs.db")]
        MODEL[("Model Artifact<br/>.joblib")]
        REP["Audit Exports<br/>.csv / .txt"]
    end

    subgraph SOC ["4. PyQt6 Dark SOC Console"]
        DASH["Dashboard & Attack Sim"]
        ALERTS["Alert Center & Blacklist"]
        ML["ML Model Studio"]
        FLOW["Flow Analytics"]
        PCAP["PCAP Forensics"]
        CFG["System Settings"]
    end

    SIM --> FE
    SNIFF --> FE
    SIM --> FT
    SNIFF --> FT
    FE --> AE
    AE --> DB
    AE <--> MODEL
    DB --> ALERTS
    DB --> REP
    FE --> DASH
    AE --> DASH
    FT --> FLOW
    ML --> AE
    PCAP -.->|"Offline rdpcap()"| AE
    CFG --> Ingestion
```

---

## Detection Engineering & ML Pipeline

### 1. Sliding-Window Feature Vector (8 Dimensions)

Every `1000 ms` cycle, `core/feature_extractor.py` aggregates packets from the trailing `5s` window (`config.json -> feature_extraction.sliding_window_sec`) into an 8-feature vector standardized via `StandardScaler`:

| Index | Feature | Description | Security Signal |
| :---: | :--- | :--- | :--- |
| `0` | `pps` | Packets per second in active window | Volumetric spikes (DDoS / Flood) |
| `1` | `bps` | Bytes per second in active window | Bandwidth saturation & bulk exfiltration |
| `2` | `avg_pkt_size` | Mean packet length (bytes) | Tiny probe floods vs. jumbo exfil frames |
| `3` | `avg_entropy` | Mean Shannon payload entropy (`0.0 – 8.0`) | Encrypted/compressed payload exfiltration |
| `4` | `syn_ratio` | `SYN` flags divided by total `TCP` packets | Half-open TCP SYN flood detection |
| `5` | `unique_src_ips` | Distinct source IP addresses | Distributed botnet vs. single-host attack |
| `6` | `unique_dst_ports` | Distinct destination ports (`> 0`) | Horizontal/vertical port scan reconnaissance |
| `7` | `tcp_ratio` | `TCP` packets divided by total packets | Protocol distribution shift |

### 2. Supported ML Algorithms & Statistical Baseline

- **Isolation Forest (`IsolationForest`)** *(Default)* — Isolates outliers using random feature partitions (`n_estimators=100`, `contamination=0.08`).
- **Local Outlier Factor (`LocalOutlierFactor`)** — Density-based novelty detection (`novelty=True`, `n_neighbors=min(20, N-1)`).
- **One-Class SVM (`OneClassSVM`)** — RBF kernel boundary estimation (`nu=contamination`, `gamma='scale'`).
- **Statistical Z-Score** — Evaluates `|pps - μ| / σ > 3.0` once at least `20` sliding windows are buffered (rolling window up to `500` samples).

### 3. Heuristic Threat Signatures (MITRE ATT&CK Alignment)

| Threat Signature | Severity | Trigger Condition | MITRE ATT&CK |
| :--- | :---: | :--- | :--- |
| **DDoS Volumetric Attack** | `Critical` | `pps > 200` and `unique_src_ips > 15` | [T1498 — Network Denial of Service](https://attack.mitre.org/techniques/T1498/) |
| **TCP SYN Flood** | `Critical` | `pps > 100` and `syn_ratio > 0.75` | [T1498.001 — Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) |
| **Port Scanning / Recon** | `High` | `unique_dst_ports > 15` | [T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Data Exfiltration (High Entropy)** | `High` | `entropy > 7.2` and `bytes_per_sec > 10000` | [T1048 — Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/) |

---

## Getting Started From Scratch

### Prerequisites

- **Python `3.10+`** (tested on Python `3.10`, `3.11`, `3.12`, and `3.14`)
- **Git**
- **Optional (only for Live Interface Sniffing mode):**
  - **Windows:** Install [Npcap](https://npcap.com/) (enable *"Install Npcap in WinPcap API-compatible Mode"* during setup) and run your terminal as **Administrator**.
  - **Linux:** Ensure `libpcap-dev` is installed and run with `sudo` or `cap_net_raw,cap_net_admin` capabilities.
  - **macOS:** Run with `sudo` so Scapy can access `/dev/bpf*`.

> **Note:** Out of the box, `config.json` defaults to `"mode": "synthetic"`, so you can launch and test the entire SOC console immediately without Npcap or root privileges.

---

### Step 1: Clone the Repository

```bash
git clone https://github.com/Sriram-J-CS/Network-Traffic-Anomaly-Detection.git
cd Network-Traffic-Anomaly-Detection
```

### Step 2: Create a Virtual Environment

<details open>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

</details>

<details>
<summary><b>Linux / macOS (bash/zsh)</b></summary>

```bash
python3 -m venv .venv
source .venv/bin/activate
```

</details>

### Step 3: Install Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4: Launch NetSentinel AI

You can launch the application using any of the following methods:

```bash
# Option 1: Direct Python entry point (All platforms)
python main.py

# Option 2: Automated environment verification + auto-install + launch
python check_env.py
```

On Windows, you can also use the included launcher scripts:

```powershell
# PowerShell launcher
.\run_app.ps1
```

```cmd
:: Command Prompt / Double-click launcher
run_app.bat
```

---

## Complete Usage Guide

### 1. Live SOC Dashboard & Attack Simulation
1. Open the **Dashboard** tab (default view on startup).
2. Observe real-time **Packet Volume (`pps`)**, **Bandwidth (`Kbps`)**, **Threat Level (`NORMAL` / `HIGH ALERT`)**, **Total Alerts**, the dual-axis timeline chart, and the protocol pie chart.
3. With capture mode set to `synthetic` (default), click any scenario in **Simulate Attack Scenario** (`DDoS Attack`, `Port Scan`, `SYN Flood`, `Exfiltration`) to inject a 10-second attack burst and watch the hybrid engine isolate the anomaly and emit alerts into the feed.

### 2. Alert Center & Incident Mitigation
1. Navigate to **Alert Center** in the left sidebar.
2. Filter incidents by severity (`All`, `Critical`, `High`, `Medium`, `Low`) or search in real time by IP address, attack type, or protocol.
3. Click **Inspect Details** on any row to view source/destination endpoints, ports, threat confidence score, mitigation status, and diagnostic payload logs.
4. Select an alert row and click **Block Selected Source IP** to persist the host into the `blocked_ips` SQLite blacklist, or **Mark As Mitigated** to update its status.
5. Click **Export Alert Logs (CSV)** to generate `security_alerts_report.csv`.

### 3. Machine Learning Studio
1. Navigate to **ML Model Studio**.
2. Choose an algorithm (`IsolationForest`, `LocalOutlierFactor`, or `OneClassSVM`), tune **Contamination Factor** (`0.01 – 0.30`), and set **Number of Trees / Estimators** (`10 – 500`).
3. Click **Retrain Model On Captured Telemetry** to fit the scaler and detector on your buffered sliding-window history.
4. Use **Export Model Artifact (`.joblib`)** and **Import Model Weights** to save or reload `model_artifact.joblib`.

### 4. Flow Analytics
1. Navigate to **Flow Analytics** and click **Refresh Analytics**.
2. Review **Top Consuming Talker Hosts** (total KB, packet count, unique peers, unique destination ports) and the **Active Stateful IP Connections Matrix**.

### 5. Offline PCAP Forensics
1. Navigate to **PCAP Forensics**.
2. Click **Load PCAP File...** and select any `.pcap` or `.pcapng` capture.
3. NetSentinel AI parses up to 500 packets for preview, computes per-packet Shannon payload entropy, and flags high-entropy (`> 7.0`) or oversized (`> 1400` bytes) frames as `ANOMALY`.

### 6. Switching to Live Network Interface Sniffing
1. Navigate to **System Settings**.
2. Change **Capture Mode** to **Real Network Interface Sniffer (Scapy)**.
3. Select your target interface (`Auto Select Default Interface`, `Ethernet`, `Wi-Fi`, or `Loopback (127.0.0.1)`).
4. Adjust detection thresholds (`DDoS Trigger Threshold`, `Port Scan Trigger Threshold`) if desired, then click **Apply & Save Configuration** (persists to `config.json` and restarts the capture worker).
5. Click **Generate Security Executive Summary** to export `security_summary_report.txt`.

---

## Configuration & Storage Reference

### `config.json`

| Section | Key | Default | Description |
| :--- | :--- | :--- | :--- |
| `sniffer` | `mode` | `"synthetic"` | `"synthetic"` (built-in simulator) or `"real"` (Scapy live capture) |
| `sniffer` | `interface` | `"auto"` | Network interface name or `"auto"` |
| `feature_extraction` | `sliding_window_sec` | `5` | Trailing window length in seconds |
| `anomaly_detection` | `active_algorithm` | `"IsolationForest"` | `"IsolationForest"`, `"LocalOutlierFactor"`, or `"OneClassSVM"` |
| `anomaly_detection` | `contamination` | `0.08` | Expected outlier proportion (`0.01 – 0.30`) |
| `anomaly_detection` | `z_score_threshold` | `3.0` | Standard deviation threshold for PPS drift |
| `anomaly_detection` | `n_estimators` | `100` | Tree count for Isolation Forest |
| `database` | `db_path` | `"traffic_logs.db"` | Local SQLite database path |

### SQLite Schema (`traffic_logs.db`)

- `traffic_metrics` — Per-window PPS, BPS, protocol counts, SYN count, mean packet size, entropy, anomaly score, and anomaly flag.
- `alerts` — Timestamp, severity, attack type, source/destination IP & port, protocol, threat score, diagnostic details, and mitigation status.
- `ip_flows` — Flow key, packet/byte counters, timestamps, and threat flag.
- `blocked_ips` — Blacklisted IP address, mitigation reason, and timestamp.

---

## Running Tests

Install `pytest` (if not already installed) and run the automated unit test suite:

```bash
pip install pytest
python -m pytest -v
```

To run the headless PyQt6 GUI smoke test:

```bash
# Linux / macOS
QT_QPA_PLATFORM=offscreen python -c "import sys; from PyQt6.QtWidgets import QApplication; import main; app = QApplication(sys.argv); w = main.MainWindow(main.load_config()); w.close(); print('GUI OK')"
```

```powershell
# Windows PowerShell
$env:QT_QPA_PLATFORM = "offscreen"
python -c "import sys; from PyQt6.QtWidgets import QApplication; import main; app = QApplication(sys.argv); w = main.MainWindow(main.load_config()); w.close(); print('GUI OK')"
```

---

## Project Structure

```text
Network-Traffic-Anomaly-Detection/
├── .github/
│   ├── ISSUE_TEMPLATE/             # Bug report & feature request templates
│   └── workflows/ci.yml            # GitHub Actions CI (compile, pytest, headless GUI)
├── core/
│   ├── __init__.py
│   ├── anomaly_engine.py           # IsolationForest, LOF, OneClassSVM, Z-Score & Threat Signatures
│   ├── database.py                 # SQLite audit log, alerts, and IP blacklist manager
│   ├── feature_extractor.py        # Sliding-window 8-feature vector aggregator
│   ├── flow_tracker.py             # Stateful IP flow & top-talker analytics
│   └── packet_sniffer.py           # Synthetic attack simulator + Scapy live sniffer
├── gui/
│   ├── __init__.py
│   ├── main_window.py              # Main SOC shell & 1s real-time processing loop
│   ├── styles.py                   # Dark CyberSOC QSS theme
│   ├── views/
│   │   ├── alerts_view.py          # Alert triage, payload inspector, IP blocking & CSV export
│   │   ├── dashboard_view.py       # Live KPI cards, charts & attack simulation triggers
│   │   ├── flow_analytics_view.py  # Top talkers & stateful connection matrix
│   │   ├── ml_studio_view.py       # Algorithm switcher, training & .joblib export/import
│   │   ├── pcap_inspector_view.py  # Offline .pcap / .pcapng entropy forensics
│   │   └── settings_view.py        # Capture mode, interface, thresholds & audit report
│   └── widgets/
│       ├── chart_widget.py         # Embedded Matplotlib real-time line & pie charts
│       ├── metric_card.py          # KPI summary card component
│       └── status_badge.py         # Severity pill indicator widget
├── tests/
│   └── test_core.py                # Unit tests for entropy, features, ML, flows & SQLite
├── check_env.py                    # Dependency verification & bootstrap launcher
├── config.json                     # Default runtime & threshold configuration
├── CONTRIBUTING.md                 # Contribution workflow
├── LICENSE                         # MIT License
├── main.py                         # Application entry point
├── requirements.txt                # Runtime Python dependencies
├── run_app.bat                     # Windows Batch launcher
├── run_app.ps1                     # Windows PowerShell launcher
└── SECURITY.md                     # Responsible use notice & vulnerability reporting
```

---

## Troubleshooting

- **Live capture shows `0` packets or fails on Windows:** Install [Npcap](https://npcap.com/) with WinPcap API compatibility enabled and run PowerShell/CMD as **Administrator**, or switch `sniffer.mode` to `"synthetic"` in **System Settings** / `config.json`.
- **Permission denied on Linux/macOS in `real` mode:** Raw socket sniffing requires elevated privileges (`sudo python main.py`) or `CAP_NET_RAW` capability on the Python binary.
- **No alerts trigger when clicking Dashboard attack buttons:** Attack simulation triggers only inject packets when Capture Mode is set to **Synthetic Traffic Generator (Simulator)**.

---

## Ethical & Responsible Use

This software is intended strictly for **educational research, defensive SOC monitoring, and authorized laboratory testing**. Do not deploy packet sniffing against networks you do not own or lack explicit written permission to monitor. See [SECURITY.md](SECURITY.md) for details.

---

<div align="center">

Built by **[Sriram J](https://github.com/Sriram-J-CS)** · [LinkedIn](https://www.linkedin.com/in/sriram-j-4965b8324/) · [Email](mailto:sriramworkspace0107@gmail.com)

</div>
