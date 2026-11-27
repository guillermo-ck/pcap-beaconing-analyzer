import os
from datetime import datetime, timezone
from typing import Tuple

from src.parser import ParsedTraffic
from src.detector import DetectionFindings
from src.reconstructor import ReconstructionResults


def assess_severity(
    findings: DetectionFindings,
    recon: ReconstructionResults,
) -> Tuple[str, str]:
    """Classify overall incident severity (심각도 등급 산정)."""
    if recon.cleartext_credentials and findings.beaconing_alerts:
        return (
            "CRITICAL",
            "Confirmed active C2 beaconing paired with cleartext credential exfiltration.",
        )
    if findings.beaconing_alerts or recon.cleartext_credentials:
        return (
            "HIGH",
            "Confirmed periodic C2 callback behavior or unencrypted credential exposure.",
        )
    if findings.dns_anomalies:
        return (
            "MEDIUM",
            "Suspicious high-entropy DNS queries (suspected DGA) detected without confirmed C2 session.",
        )
    return ("LOW", "No high-confidence C2 beaconing or credential exposure detected.")


def generate_markdown_report(
    pcap_path: str,
    traffic: ParsedTraffic,
    findings: DetectionFindings,
    recon: ReconstructionResults,
    output_path: str = "reports/triage_report.md",
) -> str:
    """Compile all investigation stages into a structured SOC Triage Report (트리아지 보고서 생성)."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    severity, rationale = assess_severity(findings, recon)

    # Collect unique malicious IPs & domains for firewall/IDS rule generation
    malicious_ips = sorted({
        *(b["dst_ip"] for b in findings.beaconing_alerts),
        *(c["dst_ip"] for c in recon.cleartext_credentials),
    })
    suspicious_domains = sorted({d["query"] for d in findings.dns_anomalies})

    lines = [
        "# SOC Incident Triage Report: Network Traffic & C2 Beaconing Analysis",
        "",
        f"- **Generated (UTC):** {generated_at}",
        f"- **Target PCAP:** `{pcap_path}`",
        f"- **Total Packets Analyzed:** {traffic.total_packets}",
        f"- **Severity Classification:** **{severity}** — {rationale}",
        "",
        "---",
        "",
        "## 1. Executive Summary & Attack Pattern",
        "",
        f"Automated forensic analysis of `{os.path.basename(pcap_path)}` identified "
        f"**{len(findings.beaconing_alerts)}** periodic C2 beaconing stream(s), "
        f"**{len(findings.dns_anomalies)}** high-entropy DNS anomaly query(ies), and "
        f"**{len(recon.cleartext_credentials)}** unencrypted authentication payload(s).",
        "",
        "### MITRE ATT&CK Mapping",
        "| Tactic | Technique ID & Name | Observed Artifact |",
        "| :--- | :--- | :--- |",
    ]

    if findings.dns_anomalies:
        lines.append(
            "| Command and Control | `T1568.002` - Dynamic Resolution: DGA | "
            f"{len(findings.dns_anomalies)} high-entropy subdomain queries |"
        )
    if recon.cleartext_credentials:
        lines.append(
            "| Credential Access | `T1552.001` - Unsecured Credentials in Network Traffic | "
            f"Cleartext HTTP POST credentials to {', '.join(malicious_ips)} |"
        )
    if findings.beaconing_alerts:
        lines.append(
            "| Command and Control | `T1071.001` - Application Layer Protocol: Web | "
            f"Periodic HTTP callbacks ({findings.beaconing_alerts[0]['mean_interval_sec']}s interval) |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 2. Indicators of Compromise (IoCs)",
        "",
        "### Malicious C2 IP Addresses",
    ])
    if malicious_ips:
        for ip in malicious_ips:
            lines.append(f"- `{ip}`")
    else:
        lines.append("- None identified.")

    lines.extend(["", "### Suspicious / DGA Domains"])
    if suspicious_domains:
        for dom in suspicious_domains:
            lines.append(f"- `{dom}`")
    else:
        lines.append("- None identified.")

    lines.extend([
        "",
        "---",
        "",
        "## 3. Technical Findings",
        "",
        "### 3.1 C2 Beaconing Analysis",
    ])
    if findings.beaconing_alerts:
        lines.extend([
            "| Source IP | Destination | Callbacks | Mean Interval | Jitter (CV) | User-Agent |",
            "| :--- | :--- | :---: | :---: | :---: | :--- |",
        ])
        for b in findings.beaconing_alerts:
            ua = ", ".join(b["user_agents"])
            lines.append(
                f"| `{b['src_ip']}` | `{b['dst_ip']}:{b['dport']}` | {b['callback_count']} | "
                f"{b['mean_interval_sec']}s | {b['cv']} | `{ua}` |"
            )
    else:
        lines.append("No periodic C2 beaconing detected.")

    lines.extend(["", "### 3.2 Reconstructed Cleartext Payloads"])
    if recon.cleartext_credentials:
        for c in recon.cleartext_credentials:
            lines.extend([
                f"- **Session:** `{c['src_ip']}` -> `{c['dst_ip']}:{c['dport']}` at `{c['time_utc']}`",
                f"- **Request:** `{c['request_line']}`",
                f"- **Exposed Fields:** `{', '.join(c['exposed_fields'])}`",
            ])
    else:
        lines.append("No cleartext authentication payloads detected.")

    lines.extend([
        "",
        "---",
        "",
        "## 4. Incident Timeline Reconstruction",
        "",
        "| Timestamp (UTC) | Stage / Category | Source -> Destination | Details |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for ev in recon.incident_timeline:
        lines.append(
            f"| {ev['time_utc']} | `{ev['category']}` | `{ev['source']}` -> `{ev['destination']}` | {ev['detail']} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 5. Actionable Firewall & IDS Mitigation Rules",
        "",
        "### Linux Host Firewall (`ufw` & `iptables`)",
        "```bash",
    ])
    for ip in malicious_ips:
        lines.append(f"sudo ufw deny out to {ip} comment 'Block C2 IoC'")
        lines.append(f"sudo iptables -A OUTPUT -d {ip} -j DROP")
    lines.extend([
        "```",
        "",
        "### Suricata IDS Detection Rules (`local.rules`)",
        "```suricata",
    ])
    sid = 1000001
    for ip in malicious_ips:
        lines.append(
            f'alert tcp $HOME_NET any -> {ip} any (msg:"SOC-TRIAGE Outbound C2 Beaconing IoC {ip}"; '
            f'classtype:trojan-activity; sid:{sid}; rev:1;)'
        )
        sid += 1
    for dom in suspicious_domains:
        lines.append(
            f'alert dns $HOME_NET any -> any 53 (msg:"SOC-TRIAGE Suspected DGA Query {dom}"; '
            f'dns.query; content:"{dom}"; nocase; classtype:trojan-activity; sid:{sid}; rev:1;)'
        )
        sid += 1
    lines.append("```")

    report_content = "\n".join(lines) + "\n"
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    return output_path
