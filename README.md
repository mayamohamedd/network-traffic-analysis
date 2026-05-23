# Network Traffic Analysis

## Description
A Python-based network traffic analyzer that captures 
and analyzes live network packets, identifies protocols,
monitors source and destination IPs, and detects 
suspicious traffic patterns.

## Lab Setup
- Machine: Kali Linux
- Target: Metasploitable 2
- Network: VirtualBox Host-only Adapter
- Tools: Scapy, Wireshark, hping3

## How it Works
The script captures all network packets and:
- Identifies protocol type (TCP, UDP, ICMP)
- Shows source and destination IP addresses
- Counts packets per IP address
- Triggers a WARNING if more than 100 packets
  are received from one IP address
- Saves all results to a log file

## Tools Used
- Python 3
- Scapy library
- Wireshark
- hping3

## How to Run
1. Install scapy:
pip3 install scapy

2. Run the analyzer:
sudo python3 traffic_analyzer.py

3. Generate traffic from another terminal:
ping <target-IP>
sudo hping3 -S -p 80 -c 50 <target-IP>

## Results
The analyzer successfully captured and identified:
- ICMP packets from ping requests
- TCP packets from hping3
- WARNING alerts for high traffic volumes
- Full traffic log saved to traffic_log.txt

## Screenshots
All screenshots are available in this repository showing:
- Traffic analyzer running
- ICMP packets being captured
- TCP packets being captured
- WARNING messages triggered
- Wireshark capture
- Traffic log file contents
