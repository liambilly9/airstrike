"""Live AP client-monitoring display using Rich.

Shows an AP-specific header (ESSID, BSSID, channel, mode, packet count),
mode-relevant counters, and the client table with a STATUS column
(PROTECTED / UNAPPROVED / TARGET / APPROVED / OFFLINE).
"""

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich.live import Live
from rich.console import Group
from typing import List, Optional
import threading

from airstrike.core.client_monitor import (
    MonitoredClient,
    MODE_LABELS,
    MODE_ALL,
    MODE_PROTECT,
    MODE_DEAUTH,
    STATUS_PROTECTED,
    STATUS_UNAPPROVED,
    STATUS_TARGET,
    STATUS_APPROVED,
    STATUS_OFFLINE,
)

# Display styling per status
_STATUS_STYLES = {
    STATUS_PROTECTED: "bold green",
    STATUS_UNAPPROVED: "bold red",
    STATUS_TARGET: "bold yellow",
    STATUS_APPROVED: "green",
    STATUS_OFFLINE: "dim",
}


class ClientMonitorTable:
    """Live monitoring view for the clients of a selected AP."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.entries: List[MonitoredClient] = []
        self.counters: dict = {}
        self.network = None
        self.mode: str = MODE_ALL
        self.packet_count: int = 1
        self.packet_count_sent: bool = False
        self.deauth_budget_sent: int = 0
        self.enforcement_active: bool = False
        self._lock = threading.Lock()
        self._live = None
        self._running = False

    # ------------------------------------------------------------------
    # Session context
    # ------------------------------------------------------------------

    def set_session(self, network, mode: str, packet_count: int) -> None:
        """Set the monitored AP, monitoring mode and deauth packet budget."""
        self.network = network
        self.mode = mode
        self.packet_count = packet_count
        self.packet_count_sent = False
        self.deauth_budget_sent = 0
        self.enforcement_active = False

    def set_packet_count_sent(self) -> None:
        """Mark the deauth budget as (at least partly) transmitted."""
        self.packet_count_sent = True

    def add_deauth_sent(self, count: int) -> None:
        """Record packets transmitted against the deauth budget."""
        self.deauth_budget_sent += count
        if count > 0:
            self.packet_count_sent = True

    def set_enforcement(self, active: bool) -> None:
        """Mark continuous deauth enforcement as active/inactive."""
        self.enforcement_active = active

    def update_entries(self, entries: List[MonitoredClient], counters: dict) -> None:
        """Update the tracked client entries and mode counters."""
        with self._lock:
            self.entries = list(entries)
            self.counters = dict(counters)

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _packet_count_label(self) -> str:
        total = self.packet_count
        sent = self.deauth_budget_sent
        if self.enforcement_active:
            state = "enforcing"
        elif sent >= total:
            state = "complete"
        elif sent > 0:
            state = "awaiting 'd' for more"
        else:
            state = "awaiting go-ahead"
        return f"{sent}/{total} transmitted ({state})"

    def _build_header(self) -> Panel:
        """Build the AP monitoring header panel."""
        network = self.network
        essid = network.display_essid if network else "Unknown"
        bssid = network.bssid if network else "Unknown"
        channel = str(network.channel) if network else "?"

        content = Text()
        content.append("ESSID: ", style="dim")
        content.append(f"{essid}  ", style="bold cyan")
        content.append("BSSID: ", style="dim")
        content.append(f"{bssid}  ", style="bold cyan")
        content.append("Channel: ", style="dim")
        content.append(f"{channel}  ", style="bold cyan")
        content.append("Mode: ", style="dim")
        content.append(f"{MODE_LABELS.get(self.mode, self.mode)}\n", style="bold magenta")
        content.append("Deauth budget: ", style="dim")
        content.append(
            self._packet_count_label(),
            style="bold yellow" if not self.packet_count_sent else "dim",
        )

        return Panel(content, border_style="magenta", padding=(0, 1))

    def _counter_items(self, counters: dict) -> List[tuple]:
        """Mode-relevant (label, value, style) counter items."""
        items = [
            ("Total", counters["total"], "bold white"),
            ("New", counters["new"], "bold cyan"),
            ("Offline", counters["offline"], "dim"),
        ]
        if self.mode == MODE_PROTECT:
            items.insert(1, ("Protected", counters["protected"], "bold green"))
            items.insert(2, ("Unapproved", counters["unapproved"], "bold red"))
        elif self.mode == MODE_DEAUTH:
            items.insert(1, ("Targets", counters["targets"], "bold yellow"))
            items.insert(2, ("Approved", counters["approved"], "green"))
        else:  # all-clients mode
            items.insert(1, ("Unapproved", counters["unapproved"], "bold red"))
        return items

    def _build_counters(self) -> Panel:
        """Build the mode-relevant counters bar."""
        with self._lock:
            counters = dict(self.counters)

        if not counters:
            counters = {
                "total": 0, "new": 0, "offline": 0, "protected": 0,
                "unapproved": 0, "targets": 0, "approved": 0,
            }

        content = Text()
        first = True
        for label, value, style in self._counter_items(counters):
            if not first:
                content.append("  |  ", style="dim")
            first = False
            content.append(f"{label}: ", style="dim")
            content.append(str(value), style=style)

        return Panel(content, border_style="magenta", padding=(0, 1))

    def _build_table(self) -> Table:
        """Build the monitored client table with STATUS column."""
        table = Table(
            title="CLIENT MONITORING",
            title_style="bold magenta",
            border_style="magenta",
            header_style="bold white on magenta",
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
        table.add_column("STATUS", width=12, justify="center")

        with self._lock:
            entries = list(self.entries)

        for idx, entry in enumerate(entries, 1):
            client = entry.client
            power_str = str(client.power)
            if client.power >= -30:
                power_style = "bold green"
            elif client.power >= -50:
                power_style = "yellow"
            elif client.power >= -70:
                power_style = "orange3"
            else:
                power_style = "red"

            row_style = "dim" if entry.status == STATUS_OFFLINE else None
            table.add_row(
                str(idx),
                client.station_mac,
                client.manufacturer or "Unknown",
                client.ip_address or "Unknown (passive)",
                client.hostname or "Unknown (passive)",
                Text(power_str, style=power_style),
                str(client.packets),
                client.first_seen.strftime("%H:%M:%S") if client.first_seen else "",
                client.last_seen.strftime("%H:%M:%S") if client.last_seen else "",
                Text(entry.status, style=_STATUS_STYLES.get(entry.status, "white")),
                style=row_style,
            )

        if not entries:
            table.add_row(*["—"] * 10, style="dim")

        return table

    def render(self) -> None:
        """Render header, counters and table (static output)."""
        self.console.print(self._build_header())
        self.console.print(self._build_counters())
        self.console.print(self._build_table())

    # ------------------------------------------------------------------
    # Live display
    # ------------------------------------------------------------------

    def start_live(self, refresh_rate: float = 1.0) -> None:
        """Start live display."""
        self._running = True
        self._live = Live(
            ClientMonitorTable._LiveView(self),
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
        """Whether the live display is currently active."""
        return self._live is not None

    def session_hint(self) -> str:
        """Prompt hint line shown while the monitoring session runs."""
        if self.mode == MODE_DEAUTH:
            return "Monitoring — Enter=refresh, d=send deauth burst, q=stop: "
        return "Monitoring — Enter=refresh, d=deauth unapproved, q=stop: "

    class _LiveView:
        """Renderable that rebuilds header, counters and table on every
        refresh cycle of the Live display."""

        def __init__(self, widget: "ClientMonitorTable"):
            self._widget = widget

        def __rich_console__(self, console, options):
            yield self._widget._build_header()
            yield self._widget._build_counters()
            yield Text()
            yield self._widget._build_table()
