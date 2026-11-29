"""Network discovery table UI using Rich."""

from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.text import Text
from rich.panel import Panel
from typing import List, Optional, Callable
from datetime import datetime
import threading

from airstrike.parsers.airodump_parser import Network
from airstrike.ui.banner import create_info_panel


class NetworkTable:
    """Live updating network discovery table."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.networks: List[Network] = []
        self.selected_index: Optional[int] = None
        self._lock = threading.Lock()
        self._live: Optional[Live] = None
        self._running = False
        self._refresh_callback: Optional[Callable] = None

    def update_networks(self, networks: List[Network]) -> None:
        """Update the network list."""
        with self._lock:
            self.networks = networks

    def set_selected(self, index: Optional[int]) -> None:
        """Set selected network index."""
        with self._lock:
            self.selected_index = index

    def set_refresh_callback(self, callback: Callable) -> None:
        """Set callback for manual refresh."""
        self._refresh_callback = callback

    def _build_table(self) -> Table:
        """Build the Rich table."""
        table = Table(
            title="WIRELESS NETWORK DISCOVERY",
            title_style="bold red",
            border_style="red",
            header_style="bold white on red",
            show_header=True,
            show_lines=True,
            expand=True,
        )

        table.add_column("ID", style="bold cyan", width=4, justify="center")
        table.add_column("ESSID", style="white", width=24)
        table.add_column("CH", style="yellow", width=4, justify="center")
        table.add_column("BSSID", style="green", width=17)
        table.add_column("STA", style="cyan", width=4, justify="center")
        table.add_column("PWR", style="magenta", width=5, justify="right")
        table.add_column("ENC", style="blue", width=8)
        table.add_column("AUTH", style="blue", width=8)
        table.add_column("CIPHER", style="blue", width=8)
        table.add_column("FIRST SEEN", style="dim white", width=10)
        table.add_column("LAST SEEN", style="dim white", width=10)

        with self._lock:
            networks = self.networks[:]
            selected = self.selected_index

        for net in networks:
            # Format power with color
            power_str = str(net.power)
            if net.power >= -30:
                power_style = "bold green"
            elif net.power >= -50:
                power_style = "yellow"
            elif net.power >= -70:
                power_style = "orange3"
            else:
                power_style = "red"
            
            # Format encryption
            enc = net.encryption
            if 'WPA3' in enc:
                enc_style = "bold green"
            elif 'WPA2' in enc:
                enc_style = "yellow"
            elif 'WPA' in enc:
                enc_style = "orange3"
            elif 'WEP' in enc:
                enc_style = "red"
            else:
                enc_style = "white"

            # Highlight selected row
            row_style = "on grey15" if net.network_id == selected else None
            
            table.add_row(
                str(net.network_id),
                net.display_essid,
                str(net.channel),
                net.bssid,
                str(net.stations_count),
                Text(power_str, style=power_style),
                Text(enc or "OPEN", style=enc_style),
                net.auth or "",
                net.cipher or "",
                net.first_seen.strftime("%H:%M:%S") if net.first_seen else "",
                net.last_seen.strftime("%H:%M:%S") if net.last_seen else "",
                style=row_style,
            )

        if not networks:
            table.add_row(*["—"] * 11, style="dim")

        return table

    def _build_status_bar(self) -> Panel:
        """Build the status bar panel."""
        with self._lock:
            interface = getattr(self, '_interface', 'unknown')
            mode = getattr(self, '_mode', 'unknown')
            status = "SCANNING" if self._running else "STOPPED"
            network_count = len(self.networks)

        content = Text()
        content.append(f"Interface: ", style="dim")
        content.append(f"{interface}  ", style="bold cyan")
        content.append(f"Mode: ", style="dim")
        content.append(f"{mode}  ", style="bold yellow")
        content.append(f"Status: ", style="dim")
        content.append(f"{status}  ", style="bold green" if self._running else "bold red")
        content.append(f"Networks: ", style="dim")
        content.append(f"{network_count}", style="bold white")

        return Panel(content, border_style="red", padding=(0, 1))

    def selection_hint(self) -> str:
        """Prompt line shown below the table while waiting for input."""
        return "Select network [ID], q=quit: "

    def set_interface_info(self, interface: str, mode: str) -> None:
        """Set interface info for status bar."""
        self._interface = interface
        self._mode = mode

    class _LiveView:
        """Renderable that rebuilds the table and status bar on every
        refresh cycle of the Live display. Rich re-renders its renderable
        once per refresh, so this keeps the display live without a
        generator (which Rich cannot render)."""

        def __init__(self, widget: "NetworkTable"):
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
            NetworkTable._LiveView(self),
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

    def print_selection_prompt(self) -> None:
        """Print network selection prompt."""
        self.console.print()
        prompt = Text()
        prompt.append(self.selection_hint(), style="bold cyan")
        prompt.append(" (or 'q' to quit)", style="dim")
        prompt.append("\nESSID reveal: '-show' = AP-centered passive discovery", style="dim cyan")
        self.console.print(prompt)

    def print_network_details(self, network: Network) -> None:
        """Print detailed network information."""
        self.console.print()
        
        details = Table.grid(padding=(0, 2))
        details.add_column(style="bold cyan", width=20)
        details.add_column(style="white")
        
        details.add_row("ESSID:", network.display_essid)
        details.add_row("BSSID:", network.bssid)
        details.add_row("Channel:", str(network.channel))
        details.add_row("Signal:", f"{network.power} dBm")
        details.add_row("Encryption:", network.encryption or "OPEN")
        details.add_row("Authentication:", network.auth or "N/A")
        details.add_row("Cipher:", network.cipher or "N/A")
        details.add_row("WPS:", network.wps or "N/A")
        details.add_row("Manufacturer:", network.manufacturer or "Unknown")
        details.add_row("Stations:", str(network.stations_count))
        details.add_row("First Seen:", network.first_seen.strftime("%Y-%m-%d %H:%M:%S") if network.first_seen else "N/A")
        details.add_row("Last Seen:", network.last_seen.strftime("%Y-%m-%d %H:%M:%S") if network.last_seen else "N/A")

        panel = Panel(
            details,
            title=f"[bold red]NETWORK DETAILS — {network.display_essid} ({network.bssid})[/bold red]",
            border_style="red",
            padding=(1, 2),
        )
        self.console.print(panel)