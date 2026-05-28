from collections import defaultdict
from scapy.all import sniff, IP, TCP

from rich.console import Console

import time

console = Console()

scan_tracker = defaultdict(set)
syn_tracker = defaultdict(int)

last_alert_time = {}

PORT_SCAN_THRESHOLD = 8
SYN_FLOOD_THRESHOLD = 30

ALERT_COOLDOWN = 30


def can_alert(ip):

    current_time = time.time()

    if ip not in last_alert_time:
        last_alert_time[ip] = current_time
        return True

    if current_time - last_alert_time[ip] > ALERT_COOLDOWN:
        last_alert_time[ip] = current_time
        return True

    return False


def detect_packet(packet):

    if IP in packet and TCP in packet:

        src_ip = packet[IP].src
        dst_port = packet[TCP].dport

        flags = packet[TCP].flags

        # Track only SYN packets
        if flags == "S":

            console.print(
                f"[cyan]SYN Packet:[/cyan] "
                f"{src_ip} -> Port {dst_port}"
            )

            syn_tracker[src_ip] += 1

            scan_tracker[src_ip].add(dst_port)

            # SYN flood detection
            if (
                syn_tracker[src_ip] > SYN_FLOOD_THRESHOLD
                and can_alert(src_ip)
            ):

                console.print(
                    f"[bold red]Potential SYN Flood Detected:[/bold red] "
                    f"{src_ip}"
                )

            # Port scan detection
            if (
                len(scan_tracker[src_ip]) > PORT_SCAN_THRESHOLD
                and can_alert(src_ip)
            ):

                console.print(
                    f"[bold yellow]Port Scan Detected:[/bold yellow] "
                    f"{src_ip}"
                )


def start_ids():

    console.print(
        "[bold cyan]Starting Intrusion Detection System...[/bold cyan]"
    )

    console.print(
        "[yellow]Press CTRL+C to stop IDS[/yellow]"
    )

    sniff(prn=detect_packet, store=False)