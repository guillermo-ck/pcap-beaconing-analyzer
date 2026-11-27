import argparse
import sys
import os

from src.parser import parse_pcap
from src.detector import run_detection
from src.reconstructor import run_reconstruction
from src.reporter import generate_markdown_report, assess_severity


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Automated PCAP Network Traffic & Malware Beaconing Triage Tool"
    )
    parser.add_argument(
        "-p", "--pcap",
        default="data/samples/mock_incident.pcap",
        help="Path to input .pcap file (default: data/samples/mock_incident.pcap)",
    )
    parser.add_argument(
        "-o", "--output",
        default="reports/triage_report.md",
        help="Path for generated Markdown triage report (default: reports/triage_report.md)",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.pcap):
        print(f"[!] Error: PCAP file not found at '{args.pcap}'", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Stage 1: Ingesting packets from {args.pcap}...")
    traffic = parse_pcap(args.pcap)
    print(
        f"    -> Parsed {traffic.total_packets} packets "
        f"({len(traffic.dns_queries)} DNS, {len(traffic.http_requests)} HTTP, {len(traffic.tcp_connections)} TCP)"
    )

    print("[*] Stage 2: Running C2 beaconing & DNS entropy detection...")
    findings = run_detection(traffic)
    print(
        f"    -> Found {len(findings.beaconing_alerts)} beaconing stream(s) "
        f"and {len(findings.dns_anomalies)} DNS anomaly(ies)"
    )

    print("[*] Stage 3: Reconstructing TCP streams & incident timeline...")
    recon = run_reconstruction(args.pcap, traffic, findings)
    print(
        f"    -> Reassembled {len(recon.tcp_streams)} TCP stream(s), "
        f"extracted {len(recon.cleartext_credentials)} cleartext credential payload(s)"
    )

    print("[*] Stage 4: Generating SOC Triage Report & firewall rules...")
    report_file = generate_markdown_report(
        pcap_path=args.pcap,
        traffic=traffic,
        findings=findings,
        recon=recon,
        output_path=args.output,
    )
    severity, _ = assess_severity(findings, recon)
    print(f"[+] Done! Incident Severity: {severity} | Report saved to -> {report_file}")


if __name__ == "__main__":
    main()