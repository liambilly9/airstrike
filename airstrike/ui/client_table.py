"""Client table UI using Rich."""

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich.columns import Columns
from rich.live import Live
from typing import List, Optional, Callable
import threading

from airstrike.parsers.airodump_parser import Client
from airstrike.ui.banner import create_info_panel


class ClientTable:
    """Client discovery table."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.clients: List[Client] = []
        self.target_network = None
        self._lock = threading.Lock()
        self._live = None
        self._running = False

    def update_clients(self, clients: List[Client]) -> None:
        """Update the client list."""
        with self._lock:
            self.clients = clients

    def set_target_network(self, network) -> None:
        """Set the target network for context."""
        self.target_network = network

    def _build_table(self) -> Table:
        """Build the Rich table for clients."""
        table = Table(
            title="CLIENT DISCOVERY",
            title_style="bold red",
            border_style="red",
            header_style="bold white on red",
            show_header=True,
            show_lines=True,
            expand=True,
        )

        table.add_column("ID", style="bold cyan", width=4, justify="center")
        table.add_column("CLIENT MAC", style="green", width=17)
        table.add_column("MANUFACTURER", style="bright_blue", width=22)
        table.add_column("IP ADDRESS", style="yellow", width=15)
        table.add_column("HOSTNAME", style="blue", width=20)
        table.add_column("PWR", style="magenta", width=5, justify="right")
        table.add_column("PKTS", style="cyan", width=6, justify="right")
        table.add_column("FIRST SEEN", style="dim white", width=10)
        table.add_column("LAST SEEN", style="dim white", width=10)

        with self._lock:
            clients = self.clients[:]

        for client in clients:
            power_str = str(client.power)
            if client.power >= -30:
                power_style = "bold green"
            elif client.power >= -50:
                power_style = "yellow"
            elif client.power >= -70:
                power_style = "orange3"
            else:
                power_style = "red"

            table.add_row(
                str(client.client_id),
                client.station_mac,
                client.manufacturer or "Unknown",
                client.ip_address or "Unknown (passive)",
                client.hostname or "Unknown (passive)",
                Text(power_str, style=power_style),
                str(client.packets),
                client.first_seen.strftime("%H:%M:%S") if client.first_seen else "",
                client.last_seen.strftime("%H:%M:%S") if client.last_seen else "",
            )

        if not clients:
            table.add_row(*["—"] * 9, style="dim")

        return table

    def _build_status_bar(self) -> Panel:
        """Build status bar for client view."""
        with self._lock:
            client_count = len(self.clients)
            network_info = ""
            if self.target_network:
                network_info = f" — {self.target_network.display_essid} ({self.target_network.bssid})"

        content = Text()
        content.append(f"Target Network: ", style="dim")
        content.append(f"{network_info.strip(' — ')}  ", style="bold cyan")
        content.append(f"Clients Found: ", style="dim")
        content.append(f"{client_count}", style="bold white")

        return Panel(content, border_style="red", padding=(0, 1))

    def selection_hint(self) -> str:
        """Prompt line shown below the table while waiting for input."""
        return "Select client(s) [e.g. 1,2 or 1[100]], q=quit: "

    def render(self) -> None:
        """Render client table."""
        table = self._build_table()
        status = self._build_status_bar()
        self.console.print(table)
        self.console.print(status)

    def start_live(self, refresh_rate: float = 1.0) -> None:
        """Start live display."""
        self._running = True
        self._live = Live(
            ClientTable._LiveView(self),
            console=self.console,
            refresh_per_second=refresh_rate,
            auto_refresh=True,
        )
        self._live.start()

    def stop_live(self) -> None:
        """Stop live display."""
        self._running = False
        if self._live:
            self._live.stop()
            self._live = None

    @property
    def is_live(self) -> bool:
        """Whether the live table display is currently active."""
        return self._live is not None

    class _LiveView:
        """Renderable that rebuilds the table and status bar on every
        refresh cycle of the Live display."""

        def __init__(self, widget: "ClientTable"):
            self._widget = widget

        def __rich_console__(self, console, options):
            from rich.console import Group
            yield self._widget._build_status_bar()
            yield Text()
            yield self._widget._build_table()

    def print_selection_prompt(self, multi: bool = True) -> None:
        """Print client selection prompt."""
        self.console.print()
        prompt = Text()
        prompt.append(self.selection_hint(), style="bold cyan")
        self.console.print(prompt)

    def print_confirmation(self, parser_result, get_name: Callable = None) -> None:
        """Print selection confirmation."""
        from airstrike.core.selection_parser import SelectionResult, SelectionParser
        if isinstance(parser_result, SelectionResult):
            if parser_result.valid:
                self.console.print(SelectionParser.format_confirmation(parser_result, get_name))
            else:
                self.console.print(f"[bold red]Error:[/bold red] {parser_result.error}")