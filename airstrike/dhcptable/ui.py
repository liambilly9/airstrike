"""UI module for rendering DHCP lease table using Rich."""

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich.console import RenderableType
from typing import List, Optional

from airstrike.dhcptable.enrichment import enrich_lease_for_display
from airstrike.dhcptable.status import StatusInterpreter, StatusInfo
from airstrike.dhcptable.router import DhcpLease
from airstrike.dhcptable.interface import NetworkConnection


class DhcpTableUI:
    """Renders DHCP lease table and related UI elements."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.status_interpreter = StatusInterpreter()

    def build_table(self, leases: List[DhcpLease], connection: Optional[NetworkConnection] = None,
                    router_info: Optional[dict] = None, show_lease_details: bool = True,
                    status_text: Optional[str] = None) -> RenderableType:
        """Build the DHCP lease table as a renderable (for Live display)."""
        from rich.console import Group
        
        if not leases:
            table = Table(
                title="DHCP LEASE TABLE",
                title_style="bold blue",
                border_style="blue",
                header_style="bold white on blue",
                show_header=True,
                show_lines=True,
                expand=True,
            )
            table.add_column("ID", style="bold cyan", width=4, justify="center")
            table.add_column("IP ADDRESS", style="green", width=15)
            table.add_column("HOSTNAME", style="white", width=20)
            table.add_column("MAC ADDRESS", style="bright_blue", width=17)
            table.add_column("MANUFACTURER", style="yellow", width=22)
            table.add_column("DEVICE TYPE", style="magenta", width=22)
            table.add_column("CONN. TYPE", style="cyan", width=10, justify="center")
            table.add_column("STATUS", style="green", width=14, justify="center")
            if show_lease_details:
                table.add_column("LEASE INFO", style="dim white", width=30)
            table.add_row("—", "No devices found", "", "", "", "", "", "", "")
            if show_lease_details:
                table.columns[-1]  # placeholder
            renderables = [table]
            if connection or router_info:
                renderables.insert(0, self._build_connection_header(connection, router_info))
            if status_text:
                renderables.append(Panel(Text.from_markup(f"[dim yellow]{status_text}[/dim yellow]"), border_style="yellow", padding=(0, 1)))
            return Group(*renderables)

        # Build table
        table = Table(
            title="DHCP LEASE TABLE",
            title_style="bold blue",
            border_style="blue",
            header_style="bold white on blue",
            show_header=True,
            show_lines=True,
            expand=True,
        )

        # Columns
        table.add_column("ID", style="bold cyan", width=4, justify="center")
        table.add_column("IP ADDRESS", style="green", width=15)
        table.add_column("HOSTNAME", style="white", width=20)
        table.add_column("MAC ADDRESS", style="bright_blue", width=17)
        table.add_column("MANUFACTURER", style="yellow", width=22)
        table.add_column("DEVICE TYPE", style="magenta", width=22)
        table.add_column("CONN. TYPE", style="cyan", width=10, justify="center")
        table.add_column("STATUS", style="green", width=14, justify="center")
        if show_lease_details:
            table.add_column("LEASE INFO", style="dim white", width=30)

        # Enrich and sort leases
        enriched = [enrich_lease_for_display(lease) for lease in leases]
        # Sort by IP address numerically
        enriched.sort(key=lambda x: tuple(int(p) for p in x['ip_address'].split('.')))

        for idx, device in enumerate(enriched, 1):
            # Status with color
            status = device['status']
            if status.lower() == 'online':
                status_display = Text("Online", style="bold green")
            elif status.lower() == 'offline':
                status_display = Text("Offline", style="bold red")
            else:
                status_display = Text(status, style="yellow")

            # Connection type
            conn_type = device['connection_type']
            if conn_type.lower() == 'wi-fi' or conn_type.lower() == 'wifi':
                conn_display = Text("Wi-Fi", style="blue")
            elif conn_type.lower() == 'ethernet':
                conn_display = Text("Ethernet", style="green")
            else:
                conn_display = Text(conn_type, style="dim")

            # Lease info
            lease_info = device.get('lease_info', '—')
            if lease_info and lease_info != '—' and len(lease_info) > 28:
                lease_info = lease_info[:25] + "..."

            row = [
                str(idx),
                device['ip_address'],
                device['hostname'],
                device['mac_address'],
                device['manufacturer'],
                device['device_type'],
                conn_display,
                status_display,
            ]
            if show_lease_details:
                row.append(lease_info)

            table.add_row(*row)

        # Build renderables
        renderables = []
        if connection or router_info:
            renderables.append(self._build_connection_header(connection, router_info))
        renderables.append(table)
        if status_text:
            renderables.append(Panel(Text.from_markup(f"[dim yellow]{status_text}[/dim yellow]"), border_style="yellow", padding=(0, 1)))

        return Group(*renderables)

    def _build_connection_header(self, connection: Optional[NetworkConnection],
                                  router_info: Optional[dict]) -> Panel:
        """Build connection and router info header panel."""
        content = Text()
        
        if connection:
            content.append("Connected Network: ", style="dim")
            content.append(f"{connection.ssid or 'Unknown'}", style="bold cyan")
            content.append(f" ({connection.bssid})" if connection.bssid else "", style="dim")
            content.append("  |  ", style="dim")
            content.append("Gateway: ", style="dim")
            content.append(f"{connection.gateway_ip}", style="bold yellow")
            content.append("  |  ", style="dim")
            content.append("Your IP: ", style="dim")
            content.append(f"{connection.ip_address}/{connection.netmask}", style="bold white")
            content.append("\n", style="dim")
        
        if router_info:
            content.append("Router: ", style="dim")
            content.append(f"{router_info.get('model', 'Unknown')}", style="bold magenta")
            content.append(f" ({router_info.get('vendor', '')})", style="dim")
            content.append(f" - {router_info.get('type', '')}", style="dim")
        
        return Panel(content, border_style="blue", padding=(0, 1))

    def render_table(self, leases: List[DhcpLease], connection: Optional[NetworkConnection] = None,
                     router_info: Optional[dict] = None, show_lease_details: bool = True) -> None:
        """Render the main DHCP lease table."""
        self.console.print(self.build_table(leases, connection, router_info, show_lease_details))
        # Print summary
        enriched = [enrich_lease_for_display(lease) for lease in leases]
        self._print_summary(enriched)

    def _print_connection_header(self, connection: Optional[NetworkConnection],
                                  router_info: Optional[dict]) -> None:
        """Print connection and router info header."""
        content = Text()
        
        if connection:
            content.append("Connected Network: ", style="dim")
            content.append(f"{connection.ssid or 'Unknown'}", style="bold cyan")
            content.append(f" ({connection.bssid})" if connection.bssid else "", style="dim")
            content.append("  |  ", style="dim")
            content.append("Gateway: ", style="dim")
            content.append(f"{connection.gateway_ip}", style="bold yellow")
            content.append("  |  ", style="dim")
            content.append("Your IP: ", style="dim")
            content.append(f"{connection.ip_address}/{connection.netmask}", style="bold white")
            content.append("\n", style="dim")
        
        if router_info:
            content.append("Router: ", style="dim")
            content.append(f"{router_info.get('model', 'Unknown')}", style="bold magenta")
            content.append(f" ({router_info.get('vendor', '')})", style="dim")
            content.append(f" - {router_info.get('type', '')}", style="dim")
        
        if content.plain:
            panel = Panel(content, border_style="blue", padding=(0, 1))
            self.console.print(panel)
            self.console.print()

    def _print_summary(self, enriched: List[dict]) -> None:
        """Print summary statistics."""
        total = len(enriched)
        online = sum(1 for d in enriched if d['status'].lower() == 'online')
        offline = sum(1 for d in enriched if d['status'].lower() == 'offline')
        wifi = sum(1 for d in enriched if d['connection_type'].lower() == 'wi-fi')
        ethernet = sum(1 for d in enriched if d['connection_type'].lower() == 'ethernet')
        unknown_conn = total - wifi - ethernet
        
        content = Text()
        content.append(f"Total: {total}  ", style="bold white")
        content.append(f"Online: {online}  ", style="bold green")
        content.append(f"Offline: {offline}  ", style="bold red")
        content.append(f"Wi-Fi: {wifi}  ", style="blue")
        content.append(f"Ethernet: {ethernet}  ", style="green")
        if unknown_conn:
            content.append(f"Unknown: {unknown_conn}  ", style="dim")
        
        self.console.print()
        self.console.print(Panel(content, border_style="blue", padding=(0, 1)))

    def render_error(self, message: str, suggestion: str = "") -> None:
        """Render error message with optional suggestion."""
        self.console.print(f"[bold red]Error:[/bold red] {message}")
        if suggestion:
            self.console.print(f"[yellow]Suggestion:[/yellow] {suggestion}")

    def render_warning(self, message: str) -> None:
        """Render warning message."""
        self.console.print(f"[bold yellow]Warning:[/bold yellow] {message}")

    def render_info(self, message: str) -> None:
        """Render info message."""
        self.console.print(f"[bold cyan]Info:[/bold cyan] {message}")

    def prompt_credentials(self) -> tuple[str, str]:
        """Prompt for router credentials."""
        from rich.prompt import Prompt
        
        self.console.print()
        self.console.print("[bold]Router Authentication Required[/bold]")
        self.console.print("Enter administrator credentials for the router.")
        self.console.print("[dim]For Huawei HG8546M, default username is often 'CMCCAdmin'[/dim]")
        self.console.print()
        
        username = Prompt.ask("Username", default="CMCCAdmin")
        password = Prompt.ask("Password", password=True)
        
        return username, password

    def confirm_action(self, message: str, default: bool = True) -> bool:
        """Confirm action with user."""
        from rich.prompt import Confirm
        return Confirm.ask(message, default=default)