from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "Other"
        ports = ""

        if packet.haslayer(TCP):
            protocol = "TCP"
            ports = f" | Ports: {packet[TCP].sport} -> {packet[TCP].dport}"
        elif packet.haslayer(UDP):
            protocol = "UDP"
            ports = f" | Ports: {packet[UDP].sport} -> {packet[UDP].dport}"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        print(f"[{protocol}] {src_ip} -> {dst_ip}{ports}")

        if packet.haslayer(Raw):
            payload = packet[Raw].load.decode("utf-8", errors="ignore").strip()
            if payload:
                print(f"    Payload: {payload[:80]}")
        print("-" * 50)

print("Starting Network Sniffer...")
sniff(prn=process_packet, count=15, store=False)
print("Capture complete.")
