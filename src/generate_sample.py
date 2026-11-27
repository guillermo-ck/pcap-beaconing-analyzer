import time
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap


def create_mock_pcap(output_path: str = "data/samples/mock_incident.pcap") -> None:
    packets = []
    base_time = time.time() - 3600  # 1 hour ago
    client_ip = "192.168.1.105"
    dns_server = "8.8.8.8"
    c2_ip = "185.220.101.42"
    legit_ip = "93.184.216.34"

    # 1. Normal DNS + HTTP baseline traffic (정상 트래픽)
    for i in range(4):
        ts = base_time + (i * 145)
        dns_pkt = (
            Ether()
            / IP(src=client_ip, dst=dns_server)
            / UDP(sport=50000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="api.github.com"))
        )
        dns_pkt.time = ts
        packets.append(dns_pkt)

        http_get = (
            Ether()
            / IP(src=client_ip, dst=legit_ip)
            / TCP(sport=51000 + i, dport=80, flags="PA", seq=100, ack=1)
            / Raw(load=b"GET /status HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        )
        http_get.time = ts + 0.2
        packets.append(http_get)

    # 2. Suspicious High-Entropy DGA DNS Queries (의심스러운 DGA DNS 질의)
    dga_domains = [
        "xk92mQp81zLq.badguy-c2.net",
        "v7nB3wRt90pA.badguy-c2.net",
        "q4zM8xLp19cV.badguy-c2.net",
        "m2kL9pQw74nZ.badguy-c2.net",
    ]
    for idx, domain in enumerate(dga_domains):
        ts = base_time + 600 + (idx * 15)
        pkt = (
            Ether()
            / IP(src=client_ip, dst=dns_server)
            / UDP(sport=52000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain))
        )
        pkt.time = ts
        packets.append(pkt)

    # 3. Cleartext HTTP Authentication Payload (암호화되지 않은 HTTP 인증 페이로드)
    auth_ts = base_time + 665
    cleartext_login = (
        Ether()
        / IP(src=client_ip, dst=c2_ip)
        / TCP(sport=53001, dport=8080, flags="PA", seq=200, ack=1)
        / Raw(
            load=(
                b"POST /gate.php HTTP/1.1\r\n"
                b"Host: 185.220.101.42:8080\r\n"
                b"User-Agent: Mozilla/4.0 (compatible; MSIE 6.0)\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                b"user=admin&pass=Winter2026!&host=WIN-WORKSTATION01"
            )
        )
    )
    cleartext_login.time = auth_ts
    packets.append(cleartext_login)

    # 4. Periodic C2 Beaconing every ~10.0s (주기적 C2 비커닝 통신 - 12 callbacks)
    for b in range(12):
        jitter = 0.05 if b % 2 == 0 else -0.04
        beacon_ts = base_time + 700 + (b * 10.0) + jitter
        beacon_pkt = (
            Ether()
            / IP(src=client_ip, dst=c2_ip)
            / TCP(sport=54000 + b, dport=443, flags="PA", seq=300 + b, ack=1)
            / Raw(
                load=(
                    b"GET /checkin?id=WIN-WORKSTATION01 HTTP/1.1\r\n"
                    b"Host: 185.220.101.42\r\n"
                    b"User-Agent: Go-http-client/1.1\r\n\r\n"
                )
            )
        )
        beacon_pkt.time = beacon_ts
        packets.append(beacon_pkt)

    packets.sort(key=lambda p: p.time)
    wrpcap(output_path, packets)
    print(f"[+] Generated {len(packets)} packets -> {output_path}")


if __name__ == "__main__":
    create_mock_pcap()
