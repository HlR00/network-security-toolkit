from scapy.all import sniff, IP
from rich.console import Console

console = Console()

def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        protocol_name = "OTHER"

        if protocol == 6:
            protocol_name = "TCP"
        elif protocol == 17:
            protocol_name = "UDP"
        elif protocol == 1:
            protocol_name = "ICMP"

        console.print(
            f"[bold green]{protocol_name}[/bold green] "
            f"{src_ip} -> {dst_ip}"
        )

def packet_sniffer():
    console.print("[yellow]Press CTRL+C to stop[/yellow]")
    sniff(prn=process_packet, store=False)
