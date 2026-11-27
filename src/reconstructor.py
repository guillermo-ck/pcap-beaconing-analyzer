import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Any

from scapy.all import rdpcap, IP, TCP, Raw
from src.parser import ParsedTraffic, parse_pcap
from src.detector import DetectionFindings, run_detection


@dataclass
class ReconstructionResults:
    tcp_streams: List[Dict[str, Any]] = field(default_factory=list)
    cleartext_credentials: List[Dict[str, Any]] = field(default_factory=list)
    incident_timeline: List[Dict[str, Any]] = field(default_factory=list)


CREDENTIAL_PATTERNS = [
    re.compile(r"(?i)(user(?:name)?|login|email)=([^&\s]+)"),
    re.compile(r"(?i)(pass(?:word|wd)?|pwd|secret|token|api_key)=([^&\s]+)"),
    re.compile(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]+)"),
]


def format_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def reconstruct_tcp_streams(pcap_path: str) -> List[Dict[str, Any]]:
    """Reassemble TCP streams ordered by sequence number (TCP 스트림 재구성)."""
    packets = rdpcap(pcap_path)
    sessions = defaultdict(list)

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw):
            flow_key = (pkt[IP].src, pkt[TCP].sport, pkt[IP].dst, pkt[TCP].dport)
            sessions[flow_key].append({
                "timestamp": float(pkt.time),
                "seq": pkt[TCP].seq,
                "payload": pkt[Raw].load.decode("utf-8", errors="ignore"),
            })

    reconstructed = []
    for (src_ip, sport, dst_ip, dport), chunks in sessions.items():
        chunks.sort(key=lambda c: (c["seq"], c["timestamp"]))
        full_payload = "".join(c["payload"] for c in chunks)
        reconstructed.append({
            "src_ip": src_ip,
            "sport": sport,
            "dst_ip": dst_ip,
            "dport": dport,
            "start_time": chunks[0]["timestamp"],
            "packet_count": len(chunks),
            "payload": full_payload,
        })

    reconstructed.sort(key=lambda s: s["start_time"])
    return reconstructed


def extract_cleartext_credentials(streams: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Scan reassembled streams for unencrypted authentication payloads (평문 인증 데이터 추출)."""
    findings = []

    for stream in streams:
        payload = stream["payload"]
        matched_items = []

        for pattern in CREDENTIAL_PATTERNS:
            for match in pattern.findall(payload):
                if isinstance(match, tuple):
                    matched_items.append(f"{match[0]}={match[1]}")
                else:
                    matched_items.append(f"BasicAuth={match}")

        if matched_items:
            request_line = payload.splitlines()[0] if payload.splitlines() else "UNKNOWN"
            findings.append({
                "timestamp": stream["start_time"],
                "time_utc": format_utc(stream["start_time"]),
                "src_ip": stream["src_ip"],
                "dst_ip": stream["dst_ip"],
                "dport": stream["dport"],
                "request_line": request_line,
                "exposed_fields": matched_items,
                "raw_snippet": payload.replace("\r\n", " | "),
                "mitre_technique": "T1552.001 - Unsecured Credentials: Credentials In Files/Network",
            })

    return findings


def build_incident_timeline(
    findings: DetectionFindings,
    credentials: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Merge all suspicious artifacts into a chronological incident timeline (침해사고 타임라인 생성)."""
    timeline = []

    for dns in findings.dns_anomalies:
        timeline.append({
            "timestamp": dns["timestamp"],
            "time_utc": format_utc(dns["timestamp"]),
            "category": "DNS_ANOMALY",
            "source": dns["src_ip"],
            "destination": dns["query"],
            "detail": f"Suspected DGA query (Entropy: {dns['shannon_entropy']})",
            "mitre": dns["mitre_technique"],
        })

    for cred in credentials:
        timeline.append({
            "timestamp": cred["timestamp"],
            "time_utc": cred["time_utc"],
            "category": "CLEARTEXT_AUTH",
            "source": cred["src_ip"],
            "destination": f"{cred['dst_ip']}:{cred['dport']}",
            "detail": f"{cred['request_line']} -> {', '.join(cred['exposed_fields'])}",
            "mitre": cred["mitre_technique"],
        })

    for beacon in findings.beaconing_alerts:
        timeline.append({
            "timestamp": beacon["first_seen"],
            "time_utc": format_utc(beacon["first_seen"]),
            "category": "C2_BEACON_START",
            "source": beacon["src_ip"],
            "destination": f"{beacon['dst_ip']}:{beacon['dport']}",
            "detail": (
                f"C2 beaconing initiated ({beacon['callback_count']} callbacks, "
                f"avg {beacon['mean_interval_sec']}s interval, CV={beacon['cv']})"
            ),
            "mitre": beacon["mitre_technique"],
        })

    timeline.sort(key=lambda e: e["timestamp"])
    return timeline


def run_reconstruction(pcap_path: str, traffic: ParsedTraffic, findings: DetectionFindings) -> ReconstructionResults:
    streams = reconstruct_tcp_streams(pcap_path)
    creds = extract_cleartext_credentials(streams)
    timeline = build_incident_timeline(findings, creds)
    return ReconstructionResults(
        tcp_streams=streams,
        cleartext_credentials=creds,
        incident_timeline=timeline,
    )


if __name__ == "__main__":
    sample_pcap = "data/samples/mock_incident.pcap"
    parsed = parse_pcap(sample_pcap)
    detected = run_detection(parsed)
    recon = run_reconstruction(sample_pcap, parsed, detected)

    print(f"=== REASSEMBLED TCP STREAMS: {len(recon.tcp_streams)} ===")
    print("\n=== EXTRACTED CLEARTEXT CREDENTIALS (평문 자격 증명 탐지) ===")
    for c in recon.cleartext_credentials:
        print(f"  [!] [{c['time_utc']}] {c['src_ip']} -> {c['dst_ip']}:{c['dport']}")
        print(f"      Request : {c['request_line']}")
        print(f"      Exposed : {', '.join(c['exposed_fields'])}")

    print("\n=== CHRONOLOGICAL INCIDENT TIMELINE (침해사고 타임라인) ===")
    for idx, event in enumerate(recon.incident_timeline, 1):
        print(
            f"  {idx}. [{event['time_utc']}] [{event['category']}] "
            f"{event['source']} -> {event['destination']} | {event['detail']}"
        )
