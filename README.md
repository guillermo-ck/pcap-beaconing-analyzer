# Network Traffic Analysis & Malware Beaconing Investigation

Automated Python pipeline for parsing `.pcap` network captures, detecting C2 (Command & Control) beaconing intervals and DNS anomalies, reconstructing TCP/HTTP streams, and generating structured SOC triage reports.

## Project Stages
- **Stage 1:** PCAP Ingestion & Protocol Filtering (`src/parser.py`)
- **Stage 2:** C2 Beaconing & DNS Entropy Detection (`src/detector.py`)
- **Stage 3:** TCP Stream Reassembly & Cleartext Credential Extraction (`src/reconstructor.py`)
- **Stage 4:** Automated SOC Triage Report & Firewall Rule Generator (`src/reporter.py`)

## Setup (Ubuntu/Debian)
```bash
sudo apt update && sudo apt install -y tshark python3-venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
