# Python Network Sniffer

A cross-platform packet sniffer built with Python and **Scapy** to capture and analyze live network traffic across **Windows, Linux, and macOS**.

## Features
- **Live Packet Capture:** Intercepts IPv4 network traffic in real time.
- **Protocol & Service Identification:** Detects `TCP`, `UDP`, and `ICMP` packets and automatically labels common services (`HTTP`, `HTTPS`, `DNS`, `SSH`, `FTP`).
- **Payload Inspection:** Extracts readable text payloads while safely identifying encrypted TLS/HTTPS traffic.
- **Traffic Summary:** Displays a protocol breakdown at the end of each capture session.

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd python-network-sniffer
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **OS-Specific Requirement:**
   - **Windows:** Install [Npcap](https://npcap.com) before running.
   - **Linux / macOS:** Built-in `libpcap` is used automatically.

## Usage

Run the script with elevated privileges (`sudo` on Linux/macOS, or Administrator Command Prompt on Windows):

```bash
sudo python3 sniffer.py
```

## Sample Output

```text
Starting Network Sniffer... (Capturing 15 packets)

[TCP (HTTPS)] 10.0.2.15 -> 20.207.73.85 | Ports: 41834 -> 443
    Payload: <Encrypted TLS/HTTPS Data - 517 bytes>
------------------------------------------------------------
[UDP (DNS)] 10.0.2.15 -> 8.8.8.8 | Ports: 54321 -> 53
------------------------------------------------------------
[ICMP (Ping/Diagnostics)] 10.0.2.15 -> 142.250.193.14
------------------------------------------------------------

===================================
       CAPTURE SUMMARY
===================================
Total IPv4 Packets : 15
TCP Packets        : 12
UDP Packets        : 2
ICMP Packets       : 1
Other Packets      : 0
===================================
```
