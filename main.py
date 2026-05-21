from rich.console import Console
from rich.panel import Panel
from scanner.port_scanner import port_scanner
from sniffer.packet_sniffer import packet_sniffer

console = Console()

def menu():
    while True:
        console.print(Panel.fit("[bold blue]Network Security Toolkit[/bold blue]"))

        console.print("\n1. Port Scanner")
        console.print("2. Packet Sniffer")
        console.print("3. Exit")

        choice = input("\nSelect option: ")

        if choice == "1":
            port_scanner()
        elif choice == "2":
            packet_sniffer()
        elif choice == "3":
            break
        else:
            console.print("[red]Invalid option[/red]")

if __name__ == "__main__":
    menu()
