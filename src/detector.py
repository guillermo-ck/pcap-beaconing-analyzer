import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Dict, Any

from src.parser import ParsedTraffic, parse_pcap


@dataclass
class DetectionFindings:
    beaconing_alerts: List[Dict[str, Any]] = field(default_factory=list)
    dns_anomalies: List[Dict[str, Any]] = field(default_factory=list)


def calculate_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (섀넌 엔트로피) of a string."""
    if not text:
        return 0.0
    freq = defaultdict(int)
    for char in text:
        freq[char] += 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 3)


def detect_beaconing(
    traffic: ParsedTraffic,
    min_callbacks: int = 5,
    max_cv_threshold: float = 0.25,
) -> List[Dict[str, Any]]:
    """Detect periodic C2 callbacks using inter-arrival delta and Coefficient of Variation (CV)."""
    flows = defaultdict(list)

    # Group outbound HTTP requests (or TCP flows) by (src_ip, dst_ip, dport)
    events = traffic.http_requests if traffic.http_requests else traffic.tcp_connections
    for event in events:
        key = (event["src_ip"], event["dst_ip"], event["dport"])
        flows[key].append(event)

    alerts = []
    for (src_ip, dst_ip, dport), flow_events in flows.items():
        if len(flow_events) < min_callbacks:
            continue

        flow_events.sort(key=lambda e: e["timestamp"])
        timestamps = [e["timestamp"] for e in flow_events]
        deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]

        mean_interval = statistics.mean(deltas)
        if mean_interval <= 0:
            continue

        stdev_interval = statistics.stdev(deltas) if len(deltas) > 1 else 0.0
        cv = stdev_interval / mean_interval  # Coefficient of Variation (변동계수)

        if cv <= max_cv_threshold:
            user_agents = list({e.get("user_agent", "N/A") for e in flow_events})
            sample_uri = flow_events[0].get("request_line", "TCP_STREAM")

            alerts.append({
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dport": dport,
                "callback_count": len(flow_events),
                "mean_interval_sec": round(mean_interval, 2),
                "stdev_sec": round(stdev_interval, 4),
                "cv": round(cv, 4),
                "first_seen": timestamps[0],
                "last_seen": timestamps[-1],
                "user_agents": user_agents,
                "sample_request": sample_uri,
                "mitre_technique": "T1071.001 - Application Layer Protocol: Web Protocols",
            })

    return alerts


def detect_dns_anomalies(
    traffic: ParsedTraffic,
    entropy_threshold: float = 3.3,
) -> List[Dict[str, Any]]:
    """Flag high-entropy DGA subdomains or unusually long DNS queries."""
    anomalies = []
    seen_queries = set()

    for dns_event in traffic.dns_queries:
        qname = dns_event["query"]
        if qname in seen_queries:
            continue
        seen_queries.add(qname)

        # Inspect the leftmost subdomain label (가장 왼쪽 서브도메인 레이블 분석)
        subdomain = qname.split(".")[0]
        entropy = calculate_shannon_entropy(subdomain)

        if entropy >= entropy_threshold or len(qname) > 50:
            anomalies.append({
                "timestamp": dns_event["timestamp"],
                "src_ip": dns_event["src_ip"],
                "query": qname,
                "subdomain": subdomain,
                "shannon_entropy": entropy,
                "length": len(qname),
                "reason": "High Subdomain Entropy (Suspected DGA)" if entropy >= entropy_threshold else "Excessive Query Length",
                "mitre_technique": "T1568.002 - Dynamic Resolution: Domain Generation Algorithms",
            })

    return anomalies


def run_detection(traffic: ParsedTraffic) -> DetectionFindings:
    return DetectionFindings(
        beaconing_alerts=detect_beaconing(traffic),
        dns_anomalies=detect_dns_anomalies(traffic),
    )


if __name__ == "__main__":
    parsed = parse_pcap("data/samples/mock_incident.pcap")
    findings = run_detection(parsed)

    print("=== C2 BEACONING ALERTS (C2 비커닝 탐지 결과) ===")
    for alert in findings.beaconing_alerts:
        print(
            f"  [!] {alert['src_ip']} -> {alert['dst_ip']}:{alert['dport']} | "
            f"Count: {alert['callback_count']} | Avg Interval: {alert['mean_interval_sec']}s | "
            f"CV: {alert['cv']} | UA: {alert['user_agents']}"
        )

    print("\n=== DNS ANOMALY ALERTS (DNS 이상 징후 탐지 결과) ===")
    for dns in findings.dns_anomalies:
        print(
            f"  [!] {dns['src_ip']} queried '{dns['query']}' | "
            f"Entropy: {dns['shannon_entropy']} | {dns['reason']}"
        )