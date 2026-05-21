import socket
import threading
from rich.console import Console
from rich.table import Table

console = Console()
open_ports = []

def scan_port(target, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)

        result = sock.connect_ex((target, port))

        if result == 0:
            open_ports.append(port)
            console.print(f"[green][OPEN][/green] {port}")

        sock.close()
    except:
        pass

def port_scanner():
    target = input("Target IP or domain: ")

    try:
        target_ip = socket.gethostbyname(target)
    except:
        console.print("[red]Invalid target[/red]")
        return

    threads = []

    for port in range(1, 1025):
        thread = threading.Thread(target=scan_port, args=(target_ip, port))
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    table = Table(title="Open Ports")
    table.add_column("Port")
    table.add_column("Status")

    for port in open_ports:
        table.add_row(str(port), "OPEN")

    console.print(table)
