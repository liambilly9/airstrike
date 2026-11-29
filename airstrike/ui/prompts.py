"""User prompts and confirmations."""

from rich.console import Console
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.text import Text
from typing import List, Optional, Any, Callable
from airstrike.core.interface import WirelessInterface
from airstrike.parsers.airodump_parser import Network, Client


class AirStrikePrompts:
    """Handles all user prompts for AirStrike."""

    def __init__(self, console: Console = None):
        self.console = console or Console()

    def select_interface(self, interfaces: List[WirelessInterface]) -> Optional[WirelessInterface]:
        """Prompt user to select a wireless interface."""
        if not interfaces:
            self.console.print("[bold red]No wireless interfaces found![/bold red]")
            return None

        # Filter to monitor-capable interfaces
        monitor_capable = [i for i in interfaces if i.monitor_mode_supported]
        
        if len(monitor_capable) == 1:
            self.console.print(f"[green]Auto-selected:[/green] {monitor_capable[0].name} ({monitor_capable[0].chipset})")
            return monitor_capable[0]
        
        if not monitor_capable:
            self.console.print("[bold yellow]Warning:[/bold yellow] No interfaces with confirmed monitor mode support")
            monitor_capable = interfaces

        self.console.print()
        self.console.print("[bold]Available Wireless Interfaces:[/bold]")
        
        for idx, iface in enumerate(monitor_capable, 1):
            status = "✓ Monitor" if iface.monitor_mode_supported else "✗ No Monitor"
            self.console.print(f"  [cyan]{idx}.[/cyan] {iface.name:10s} {iface.driver:15s} {iface.chipset:20s} [{status}]")
        
        while True:
            try:
                choice = IntPrompt.ask(
                    "\nSelect interface",
                    choices=[str(i) for i in range(1, len(monitor_capable) + 1)],
                    show_choices=False,
                )
                return monitor_capable[choice - 1]
            except (KeyboardInterrupt, EOFError):
                # User aborted (Ctrl+C) or input stream closed: exit cleanly
                self.console.print("\n[yellow]Interface selection cancelled[/yellow]")
                return None
            except Exception:
                self.console.print("[red]Invalid selection[/red]")

    def confirm_kill_processes(self, processes: List[str]) -> bool:
        """Confirm killing interfering processes."""
        if not processes:
            return True

        self.console.print()
        self.console.print("[bold yellow]The following processes may interfere with monitor mode:[/bold yellow]")
        for proc in processes:
            self.console.print(f"  • {proc}")
        
        return Confirm.ask("\nStop these processes?", default=True)

    def confirm_monitor_mode(self, interface: str) -> bool:
        """Confirm starting monitor mode."""
        self.console.print()
        return Confirm.ask(f"Start monitor mode on [cyan]{interface}[/cyan]?", default=True)

    def select_network(self, networks: List[Network]) -> Optional[Network]:
        """Prompt user to select a network."""
        if not networks:
            self.console.print("[bold red]No networks discovered![/bold red]")
            return None

        while True:
            try:
                choice = Prompt.ask("\nSelect network", default="")
                if choice.lower() in ('q', 'quit', 'exit'):
                    return None
                
                try:
                    network_id = int(choice)
                    for net in networks:
                        if net.network_id == network_id:
                            return net
                    self.console.print("[red]Invalid network ID[/red]")
                except ValueError:
                    self.console.print("[red]Please enter a number[/red]")
            except KeyboardInterrupt:
                return None

    def select_clients(self, clients: List[Client], multi: bool = True) -> List[Client]:
        """Prompt user to select clients."""
        if not clients:
            self.console.print("[bold red]No clients found![/bold red]")
            return []

        from airstrike.core.selection_parser import SelectionParser
        
        parser = SelectionParser(max_index=len(clients))
        
        while True:
            try:
                if multi:
                    prompt_text = "Select clients (e.g., 1,2,3 or 1[100],2[1000])"
                else:
                    prompt_text = "Select client"
                
                choice = Prompt.ask(f"\n{prompt_text}", default="")
                
                if choice.lower() in ('q', 'quit', 'exit', ''):
                    return []
                
                result = parser.parse_client_selection(choice, len(clients))
                
                if result.valid:
                    selected = []
                    for item in result.items:
                        for client in clients:
                            if client.client_id == item.index:
                                selected.append(client)
                                break
                    
                    # Print confirmation
                    self.console.print()
                    from airstrike.core.selection_parser import SelectionParser
                    self.console.print(SelectionParser.format_confirmation(result,
                        lambda idx: next((c.station_mac for c in clients if c.client_id == idx), f"Client {idx}")
                    ))
                    
                    if Confirm.ask("Confirm selection?", default=True):
                        return selected
                else:
                    self.console.print(f"[bold red]Error:[/bold red] {result.error}")
                    
            except KeyboardInterrupt:
                return []

    def confirm_action(self, message: str, default: bool = True) -> bool:
        """General confirmation prompt."""
        return Confirm.ask(message, default=default)

    def get_input(self, prompt: str, default: str = "", password: bool = False) -> str:
        """Get text input."""
        if default:
            return Prompt.ask(prompt, default=default, password=password)
        # No default: avoids Rich rendering an empty "()" default suffix,
        # and pressing Enter simply returns an empty string.
        return Prompt.ask(prompt, password=password)

    def show_message(self, message: str, style: str = "white") -> None:
        """Show a message."""
        self.console.print(f"[{style}]{message}[/{style}]")

    def show_error(self, message: str) -> None:
        """Show an error message."""
        self.console.print(f"[bold red]Error:[/bold red] {message}")

    def show_warning(self, message: str) -> None:
        """Show a warning message."""
        self.console.print(f"[bold yellow]Warning:[/bold yellow] {message}")

    def show_success(self, message: str) -> None:
        """Show a success message."""
        self.console.print(f"[bold green]Success:[/bold green] {message}")

    def show_info(self, message: str) -> None:
        """Show an info message."""
        self.console.print(f"[bold cyan]Info:[/bold cyan] {message}")

    def wait_for_enter(self, message: str = "Press Enter to continue...") -> None:
        """Wait for user to press Enter."""
        Prompt.ask(message, default="", show_default=False)