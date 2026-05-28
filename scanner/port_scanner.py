import socket
import threading

from rich.console import Console
from rich.table import Table

from utils.banner_grabber import grab_banner

console = Console()

results = []
lock = threading.Lock()

def scan_port(target, port):

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)

        result = sock.connect_ex((target, port))

        if result == 0:

            try:
                service = socket.getservbyport(port)
            except:
                service = "unknown"

            banner = grab_banner(target, port)

            with lock:
                results.append({
                    "port": port,
                    "service": service,
                    "banner": banner
                })

                console.print(
                    f"[green][OPEN][/green] "
                    f"Port {port} | "
                    f"{service}"
                )

        sock.close()

    except:
        pass


def port_scanner():

    results.clear()

    target = input("Target IP or domain: ")

    try:
        target_ip = socket.gethostbyname(target)

    except:
        console.print("[red]Invalid target[/red]")
        return

    console.print(
        f"\n[bold cyan]Scanning[/bold cyan] "
        f"{target_ip}\n"
    )

    threads = []

    for port in range(1, 1025):

        thread = threading.Thread(
            target=scan_port,
            args=(target_ip, port)
        )

        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    table = Table(title="Scan Results")

    table.add_column("Port", style="cyan")
    table.add_column("Service", style="green")
    table.add_column("Banner", style="yellow")

    for result in results:

        table.add_row(
            str(result["port"]),
            result["service"],
            result["banner"][:50]
        )

    console.print(table)