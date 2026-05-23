from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
import time
import datetime

packet_count = defaultdict(int)
protocol_count = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
log_file = open("traffic_log.txt", "w")

def log(message):
    print(message)
    log_file.write(message + "\n")
    log_file.flush()

def analyze(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")

        if TCP in packet:
            protocol = "TCP"
            protocol_count["TCP"] += 1
        elif UDP in packet:
            protocol = "UDP"
            protocol_count["UDP"] += 1
        elif ICMP in packet:
            protocol = "ICMP"
            protocol_count["ICMP"] += 1
        else:
            protocol = "OTHER"
            protocol_count["OTHER"] += 1

        packet_count[src_ip] += 1
        log(f"[{timestamp}] {protocol} | {src_ip} → {dst_ip} | Total from this IP: {packet_count[src_ip]}")

        if packet_count[src_ip] > 100:
            log(f"[WARNING] High traffic from {src_ip} — possible attack!")

log("=" * 60)
log("Network Traffic Analyzer Started")
log("=" * 60)

try:
    sniff(prn=analyze, store=0)
except KeyboardInterrupt:
    log("\n" + "=" * 60)
    log("Traffic Summary:")
    log(f"TCP packets:   {protocol_count['TCP']}")
    log(f"UDP packets:   {protocol_count['UDP']}")
    log(f"ICMP packets:  {protocol_count['ICMP']}")
    log(f"Other packets: {protocol_count['OTHER']}")
    log("=" * 60)
    log_file.close()
