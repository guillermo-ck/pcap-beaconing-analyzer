from dataclasses import dataclass, field
from typing import List, Dict, Any
from scapy.all import rdpcap, IP, TCP, DNS, DNSQR, Raw


@dataclass
class ParsedTraffic:
    total_packets: int = 0
    dns_queries: List[Dict[str, Any]] = field(default_factory=list)
    http_requests: List[Dict[str, Any]] = field(default_factory=list)
    tcp_connections: List[Dict[str, Any]] = field(default_factory=list)


def parse_pcap(pcap_path: str) -> ParsedTraffic:
    """Ingest a .pcap file and categorize DNS, HTTP, and TCP flow events."""
    packets = rdpcap(pcap_path)
    traffic = ParsedTraffic(total_packets=len(packets))

    for idx, pkt in enumerate(packets):
        if not pkt.haslayer(IP):
            continue

        timestamp = float(pkt.time)
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst

        # Extract DNS Queries (DNS 질의 추출)
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            traffic.dns_queries.append({
                "packet_id": idx,
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "query": qname,
                "qtype": pkt[DNSQR].qtype,
            })

        # Extract TCP Connections & HTTP Payloads (TCP 연결 및 HTTP 페이로드 추출)
        if pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            flags = str(pkt[TCP].flags)

            traffic.tcp_connections.append({
                "packet_id": idx,
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "sport": sport,
                "dport": dport,
                "flags": flags,
            })

            if pkt.haslayer(Raw):
                payload = pkt[Raw].load.decode("utf-8", errors="ignore")
                http_methods = ("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ")
                if payload.startswith(http_methods):
                    lines = payload.split("\r\n")
                    request_line = lines[0]
                    headers = {}
                    body = ""

                    if "\r\n\r\n" in payload:
                        header_part, body = payload.split("\r\n\r\n", 1)
                        for line in header_part.split("\r\n")[1:]:
                            if ": " in line:
                                k, v = line.split(": ", 1)
                                headers[k.lower()] = v

                    traffic.http_requests.append({
                        "packet_id": idx,
                        "timestamp": timestamp,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "sport": sport,
                        "dport": dport,
                        "request_line": request_line,
                        "host": headers.get("host", dst_ip),
                        "user_agent": headers.get("user-agent", "N/A"),
                        "body": body,
                    })

    return traffic


if __name__ == "__main__":
    result = parse_pcap("data/samples/mock_incident.pcap")
    print(f"Total Packets : {result.total_packets}")
    print(f"DNS Queries   : {len(result.dns_queries)}")
    print(f"HTTP Requests : {len(result.http_requests)}")
    print(f"TCP Events    : {len(result.tcp_connections)}")
    print("\nSample HTTP Requests:")
    for req in result.http_requests[:5]:
        print(
            f"  [{req['timestamp']:.2f}] {req['src_ip']} -> {req['dst_ip']}:{req['dport']} "
            f"| {req['request_line']} | UA: {req['user_agent']}"
        )
