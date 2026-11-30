from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

# Common port numbers mapped to their service names
COMMON_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3389: "RDP",
}

# Dictionary to count packets by protocol
packet_counts = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "OTHER": 0
}

def get_service_name(sport, dport):
    if dport in COMMON_PORTS:
        return COMMON_PORTS[dport]
    if sport in COMMON_PORTS:
        return COMMON_PORTS[sport]
    return "Unknown"

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "OTHER"
        ports = ""
        service = ""

        if packet.haslayer(TCP):
            protocol = "TCP"
            packet_counts["TCP"] += 1
            sport, dport = packet[TCP].sport, packet[TCP].dport
            service = f" ({get_service_name(sport, dport)})"
            ports = f" | Ports: {sport} -> {dport}"
        elif packet.haslayer(UDP):
            protocol = "UDP"
            packet_counts["UDP"] += 1
            sport, dport = packet[UDP].sport, packet[UDP].dport
            service = f" ({get_service_name(sport, dport)})"
            ports = f" | Ports: {sport} -> {dport}"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            packet_counts["ICMP"] += 1
            service = " (Ping/Diagnostics)"
        else:
            packet_counts["OTHER"] += 1

        print(f"[{protocol}{service}] {src_ip} -> {dst_ip}{ports}")

        if packet.haslayer(Raw):
            raw_data = packet[Raw].load
            if "HTTPS" in service:
                print(f"    Payload: <Encrypted TLS/HTTPS Data - {len(raw_data)} bytes>")
            else:
                text = raw_data.decode("utf-8", errors="ignore").strip()
                clean_text = "".join(ch for ch in text if ch.isprintable())
                if clean_text:
                    print(f"    Payload: {clean_text[:80]}")

        print("-" * 60)

def print_summary():
    total = sum(packet_counts.values())
    print("\n" + "=" * 35)
    print("       CAPTURE SUMMARY")
    print("=" * 35)
    print(f"Total IPv4 Packets : {total}")
    print(f"TCP Packets        : {packet_counts['TCP']}")
    print(f"UDP Packets        : {packet_counts['UDP']}")
    print(f"ICMP Packets       : {packet_counts['ICMP']}")
    print(f"Other Packets      : {packet_counts['OTHER']}")
    print("=" * 35)

if __name__ == "__main__":
    print("Starting Network Sniffer... (Capturing 15 packets)\n")
    try:
        sniff(prn=process_packet, count=15, store=False)
        print_summary()
    except PermissionError:
        print("[!] Permission Denied: Please run this script with 'sudo' (Linux/macOS) or as Administrator (Windows).")

