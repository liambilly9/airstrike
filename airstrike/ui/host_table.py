"""Host/Client table UI using Rich for global host discovery."""

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich.live import Live
from typing import List, Optional, Callable
import threading

from airstrike.parsers.airodump_parser import Client, Network
from airstrike.ui.banner import create_info_panel


class HostTable:
    """Live updating wireless host/client discovery table."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.clients: List[Client] = []
        self.networks: List[Network] = []  # For ESSID/BSSID lookup
        self.selected_indices: List[int] = []
        self._lock = threading.Lock()
        self._live: Optional[Live] = None
        self._running = False
        self._interface = "unknown"
        self._mode = "unknown"
        # Filter context for display
        self._filter_essid: Optional[str] = None
        self._filter_bssid: Optional[str] = None
        self._filter_matching_aps: int = 0
        self._filter_total_clients: int = 0

    def update_data(self, clients: List[Client], networks: List[Network]) -> None:
        """Update the client and network lists."""
        with self._lock:
            self.clients = clients
            self.networks = networks
            # Enrich clients with ESSID from networks
            self._enrich_clients_with_network_info()
            # Reassign client_id to match display position (1, 2, 3...)
            # so selection input matches what user sees in the table
            for idx, client in enumerate(self.clients, 1):
                client.client_id = idx

    def _enrich_clients_with_network_info(self) -> None:
        """Enrich clients with ESSID and encryption from network data."""
        # Build BSSID -> (ESSID, encryption) mapping from networks
        bssid_to_essid = {net.bssid.upper(): net.essid for net in self.networks}
        bssid_to_enc = {net.bssid.upper(): self._format_encryption(net) for net in self.networks}
        
        for client in self.clients:
            # Set ESSID from connected BSSID
            if client.bssid and client.bssid.upper() != "(NOT ASSOCIATED)":
                client_essid = bssid_to_essid.get(client.bssid.upper(), "<unknown>")
                client_enc = bssid_to_enc.get(client.bssid.upper(), "")
                # Store in a custom attribute for display
                client._connected_essid = client_essid
                client._connected_enc = client_enc
            else:
                client._connected_essid = "(not associated)"
                client._connected_enc = ""

    def _format_encryption(self, network: 'Network') -> str:
        """Format encryption string from network data."""
        parts = []
        if network.encryption:
            parts.append(network.encryption.upper())
        if network.cipher:
            parts.append(network.cipher.upper())
        if network.auth:
            parts.append(network.auth.upper())
        return " ".join(parts) if parts else "OPN"

    def _build_table(self) -> Table:
        """Build the Rich table for hosts/clients."""
        table = Table(
            title="WIRELESS HOST DISCOVERY",
            title_style="bold red",
            border_style="red",
            header_style="bold white on red",
            show_header=True,
            show_lines=True,
            expand=True,
        )

        table.add_column("ID", style="bold cyan", width=4, justify="center")
        table.add_column("HOST MAC", style="green", width=17)
        table.add_column("MANUFACTURER", style="bright_blue", width=22)
        table.add_column("PWR", style="magenta", width=5, justify="right")
        table.add_column("ESSID", style="white", width=24)
        table.add_column("BSSID", style="green", width=17)
        table.add_column("CH", style="yellow", width=4, justify="center")
        table.add_column("PROBED ESSIDs", style="bright_blue", width=28)
        table.add_column("ENC", style="yellow", width=18)
        table.add_column("PKTS", style="cyan", width=6, justify="right")
        table.add_column("LAST SEEN", style="dim white", width=10)

        with self._lock:
            clients = self.clients[:]
            selected = set(self.selected_indices)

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

            # Get connected ESSID (enriched)
            essid = getattr(client, '_connected_essid', "<unknown>")
            if not essid:
                essid = "<unknown>"

            # Get channel from network if available
            channel = ""
            for net in self.networks:
                if net.bssid.upper() == client.bssid.upper():
                    channel = str(net.channel)
                    break

            # Probed ESSIDs
            probed = client.probes if client.probes else ""

            # Get encryption from connected network
            enc = getattr(client, '_connected_enc', "")

            # Highlight selected rows
            row_style = "on grey15" if client.client_id in selected else None

            table.add_row(
                str(client.client_id),
                client.station_mac,
                client.manufacturer or "Unknown",
                Text(power_str, style=power_style),
                essid,
                client.bssid if client.bssid != "(not associated)" else "(not associated)",
                channel,
                probed,
                enc,
                str(client.packets),
                client.last_seen.strftime("%H:%M:%S") if client.last_seen else "",
                style=row_style,
            )

        if not clients:
            table.add_row(*["—"] * 11, style="dim")

        return table

    def _build_status_bar(self) -> Panel:
        """Build status bar for host view."""
        with self._lock:
            client_count = len(self.clients)
            associated_count = sum(1 for c in self.clients if c.bssid and c.bssid.upper() != "(NOT ASSOCIATED)")
            filter_essid = self._filter_essid
            filter_bssid = self._filter_bssid
            filter_matching_aps = self._filter_matching_aps
            filter_total_clients = self._filter_total_clients

        content = Text()
        content.append(f"Interface: ", style="dim")
        content.append(f"{self._interface}  ", style="bold cyan")
        content.append(f"Mode: ", style="dim")
        content.append(f"{self._mode}  ", style="bold yellow")
        content.append(f"Status: ", style="dim")
        content.append(f"{'SCANNING' if self._running else 'STOPPED'}  ", style="bold green" if self._running else "bold red")

        # Add filter context if active
        if filter_essid or filter_bssid:
            content.append(f"  ", style="dim")
            if filter_essid:
                content.append(f"FILTER: ESSID = ", style="dim")
                content.append(f"{filter_essid}", style="bold yellow")
            elif filter_bssid:
                content.append(f"FILTER: BSSID = ", style="dim")
                content.append(f"{filter_bssid}", style="bold yellow")
            content.append(f"  MATCHING APs: ", style="dim")
            content.append(f"{filter_matching_aps}", style="bold cyan")
            content.append(f"  CLIENTS: ", style="dim")
            content.append(f"{filter_total_clients}", style="bold white")
        else:
            content.append(f"Hosts: ", style="dim")
            content.append(f"{client_count}", style="bold white")
            content.append(f"  Associated: ", style="dim")
            content.append(f"{associated_count}", style="bold yellow")

        return Panel(content, border_style="red", padding=(0, 1))

    def selection_hint(self) -> str:
        """Prompt line shown below the table while waiting for input."""
        return "Select host(s) [e.g. 1,2 or 1[100]], q=quit: "

    def set_interface_info(self, interface: str, mode: str) -> None:
        """Set interface info for status bar."""
        self._interface = interface
        self._mode = mode

    def set_filter_context(self, essid: Optional[str] = None, bssid: Optional[str] = None,
                           matching_aps: int = 0, total_clients: int = 0) -> None:
        """Set filter context for display in status bar."""
        with self._lock:
            self._filter_essid = essid
            self._filter_bssid = bssid
            self._filter_matching_aps = matching_aps
            self._filter_total_clients = total_clients

    def set_selected(self, indices: List[int]) -> None:
        """Set selected host indices."""
        with self._lock:
            self.selected_indices = indices

    class _LiveView:
        """Renderable that rebuilds the table and status bar on every refresh cycle."""

        def __init__(self, widget: "HostTable"):
            self._widget = widget

        def __rich_console__(self, console, options):
            from rich.console import Group
            yield self._widget._build_status_bar()
            yield Text()
            yield self._widget._build_table()

    def start_live(self, refresh_rate: float = 1.0) -> None:
        """Start live display."""
        self._running = True
        self._live = Live(
            HostTable._LiveView(self),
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

    def render_once(self) -> None:
        """Render table once (non-live)."""
        table = self._build_table()
        status = self._build_status_bar()
        self.console.print(table)
        self.console.print(status)

    def print_selection_prompt(self, multi: bool = True) -> None:
        """Print host selection prompt."""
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