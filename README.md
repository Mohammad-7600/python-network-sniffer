# Python Network Sniffer

A cross-platform Python packet sniffer built using **Scapy** to capture and analyze live network traffic across Windows, Linux, and macOS.

## Features
- Captures live IPv4 packets (`TCP`, `UDP`, `ICMP`).
- Displays source and destination IP addresses, port numbers, and readable payloads.

## How to Run Locally
1. Install dependencies: `pip install -r requirements.txt`
2. Windows users: Install [Npcap](https://npcap.com).
3. Run with Administrator/sudo privileges: `python sniffer.py`
