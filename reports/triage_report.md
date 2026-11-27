# SOC Incident Triage Report: Network Traffic & C2 Beaconing Analysis

- **Generated (UTC):** 2026-11-27 17:15:14 UTC
- **Target PCAP:** `data/samples/mock_incident.pcap`
- **Total Packets Analyzed:** 25
- **Severity Classification:** **CRITICAL** — Confirmed active C2 beaconing paired with cleartext credential exfiltration.

---

## 1. Executive Summary & Attack Pattern

Automated forensic analysis of `mock_incident.pcap` identified **1** periodic C2 beaconing stream(s), **4** high-entropy DNS anomaly query(ies), and **1** unencrypted authentication payload(s).

### MITRE ATT&CK Mapping
| Tactic | Technique ID & Name | Observed Artifact |
| :--- | :--- | :--- |
| Command and Control | `T1568.002` - Dynamic Resolution: DGA | 4 high-entropy subdomain queries |
| Credential Access | `T1552.001` - Unsecured Credentials in Network Traffic | Cleartext HTTP POST credentials to 185.220.101.42 |
| Command and Control | `T1071.001` - Application Layer Protocol: Web | Periodic HTTP callbacks (9.99s interval) |

---

## 2. Indicators of Compromise (IoCs)

### Malicious C2 IP Addresses
- `185.220.101.42`

### Suspicious / DGA Domains
- `m2kL9pQw74nZ.badguy-c2.net`
- `q4zM8xLp19cV.badguy-c2.net`
- `v7nB3wRt90pA.badguy-c2.net`
- `xk92mQp81zLq.badguy-c2.net`

---

## 3. Technical Findings

### 3.1 C2 Beaconing Analysis
| Source IP | Destination | Callbacks | Mean Interval | Jitter (CV) | User-Agent |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `192.168.1.105` | `185.220.101.42:443` | 12 | 9.99s | 0.0094 | `Go-http-client/1.1` |

### 3.2 Reconstructed Cleartext Payloads
- **Session:** `192.168.1.105` -> `185.220.101.42:8080` at `2026-11-27 15:27:26 UTC`
- **Request:** `POST /gate.php HTTP/1.1`
- **Exposed Fields:** `user=admin, pass=Winter2026!`

---

## 4. Incident Timeline Reconstruction

| Timestamp (UTC) | Stage / Category | Source -> Destination | Details |
| :--- | :--- | :--- | :--- |
| 2026-11-27 15:26:21 UTC | `DNS_ANOMALY` | `192.168.1.105` -> `xk92mQp81zLq.badguy-c2.net` | Suspected DGA query (Entropy: 3.585) |
| 2026-11-27 15:26:36 UTC | `DNS_ANOMALY` | `192.168.1.105` -> `v7nB3wRt90pA.badguy-c2.net` | Suspected DGA query (Entropy: 3.585) |
| 2026-11-27 15:26:51 UTC | `DNS_ANOMALY` | `192.168.1.105` -> `q4zM8xLp19cV.badguy-c2.net` | Suspected DGA query (Entropy: 3.585) |
| 2026-11-27 15:27:06 UTC | `DNS_ANOMALY` | `192.168.1.105` -> `m2kL9pQw74nZ.badguy-c2.net` | Suspected DGA query (Entropy: 3.585) |
| 2026-11-27 15:27:26 UTC | `CLEARTEXT_AUTH` | `192.168.1.105` -> `185.220.101.42:8080` | POST /gate.php HTTP/1.1 -> user=admin, pass=Winter2026! |
| 2026-11-27 15:28:01 UTC | `C2_BEACON_START` | `192.168.1.105` -> `185.220.101.42:443` | C2 beaconing initiated (12 callbacks, avg 9.99s interval, CV=0.0094) |

---

## 5. Actionable Firewall & IDS Mitigation Rules

### Linux Host Firewall (`ufw` & `iptables`)
```bash
sudo ufw deny out to 185.220.101.42 comment 'Block C2 IoC'
sudo iptables -A OUTPUT -d 185.220.101.42 -j DROP
```

### Suricata IDS Detection Rules (`local.rules`)
```suricata
alert tcp $HOME_NET any -> 185.220.101.42 any (msg:"SOC-TRIAGE Outbound C2 Beaconing IoC 185.220.101.42"; classtype:trojan-activity; sid:1000001; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"SOC-TRIAGE Suspected DGA Query m2kL9pQw74nZ.badguy-c2.net"; dns.query; content:"m2kL9pQw74nZ.badguy-c2.net"; nocase; classtype:trojan-activity; sid:1000002; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"SOC-TRIAGE Suspected DGA Query q4zM8xLp19cV.badguy-c2.net"; dns.query; content:"q4zM8xLp19cV.badguy-c2.net"; nocase; classtype:trojan-activity; sid:1000003; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"SOC-TRIAGE Suspected DGA Query v7nB3wRt90pA.badguy-c2.net"; dns.query; content:"v7nB3wRt90pA.badguy-c2.net"; nocase; classtype:trojan-activity; sid:1000004; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"SOC-TRIAGE Suspected DGA Query xk92mQp81zLq.badguy-c2.net"; dns.query; content:"xk92mQp81zLq.badguy-c2.net"; nocase; classtype:trojan-activity; sid:1000005; rev:1;)
```
