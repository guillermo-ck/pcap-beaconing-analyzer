
# Network Traffic Analysis & Malware Beaconing Investigation

Automated Python forensic pipeline for parsing `.pcap` packet captures, detecting periodic C2 (Command & Control) beaconing intervals and high-entropy DNS anomalies, reconstructing TCP/HTTP streams, and generating structured SOC triage reports with actionable firewall and Suricata IDS rules.

## Pipeline Architecture
- **Stage 1 (`src/parser.py`):** PCAP packet ingestion and protocol filtering (DNS, HTTP, TCP).
- **Stage 2 (`src/detector.py`):** C2 beaconing detection via inter-arrival time Coefficient of Variation ($CV$) and DGA domain detection via Shannon entropy.
- **Stage 3 (`src/reconstructor.py`):** Sequence-ordered TCP stream reassembly, cleartext credential extraction, and UTC incident timeline reconstruction.
- **Stage 4 (`src/reporter.py` & `src/main.py`):** Automated SOC Triage Report generator with MITRE ATT&CK mappings and `ufw` / `iptables` / Suricata mitigation rules.

## Quickstart (Ubuntu/Debian)
```bash
git clone https://github.com/guillermo-ck/pcap-beaconing-analyzer.git
cd pcap-beaconing-analyzer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Generate synthetic incident PCAP & run full analysis
python3 src/generate_sample.py
python3 -m src.main -p data/samples/mock_incident.pcap -o reports/triage_report.md
```
