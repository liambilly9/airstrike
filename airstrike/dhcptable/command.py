"""DHCP Table command implementation.

Coordinates interface selection, router communication, and display.
"""

import logging
import signal
from typing import Optional, List

from rich.console import Console
from rich.live import Live

from airstrike.core.interface import WirelessInterface
from airstrike.core.process_manager import ProcessManager
from airstrike.ui.prompts import AirStrikePrompts

from airstrike.dhcptable.interface import DhcpTableInterfaceManager, NetworkConnection
from airstrike.dhcptable.router import RouterProviderFactory, RouterCredentials
from airstrike.dhcptable.ui import DhcpTableUI
from airstrike.dhcptable.host_discovery import discover_hosts_managed
from airstrike.dhcptable.router import DhcpLease

logger = logging.getLogger(__name__)


class DhcpTableCommand:
    """Main command handler for dhcptable."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.prompts = AirStrikePrompts(self.console)
        self.interface_manager = DhcpTableInterfaceManager(ProcessManager())
        self.ui = DhcpTableUI(self.console)

    def run(self, interface_name: Optional[str] = None, quick: bool = False) -> int:
        """Run the dhcptable command.
        
        Args:
            interface_name: Optional interface name. If None, show selection prompt.
            quick: If True, only use fast discovery methods (ARP table + arp-scan)
            
        Returns:
            Exit code (0 for success)
        """
        # Print banner
        from airstrike.ui.banner import print_banner
        print_banner(self.console)

        # Check root privileges
        import os
        if os.geteuid() != 0:
            self.prompts.show_error("dhcptable requires root privileges. Run with sudo.")
            return 1

        # Step 1: Get and validate interface
        connection = self._get_validated_interface(interface_name)
        if not connection:
            return 1

        # Step 2: Try to get router DHCP table without credentials
        self.ui.render_info(f"Attempting to access router at {connection.gateway_ip}...")
        router_leases, router_info = self._try_router_unauthenticated(connection.gateway_ip)

        # Step 3: Always do managed-mode host discovery as baseline with progressive display
        mode_str = "quick " if quick else ""
        self.ui.render_info(f"Discovering hosts on local network ({mode_str}managed mode)...")
        
        # Run discovery with Live progressive display
        all_leases = []
        interrupted = False
        live_display = None
        
        def on_update(leases: List[DhcpLease], phase: str = "") -> None:
            nonlocal all_leases
            all_leases = self._merge_leases(router_leases, leases)
            status = f"Discovered {len(all_leases)} device(s) — {phase}"
            if phase:
                status += " (scanning... Ctrl+C to stop)"
            renderable = self.ui.build_table(all_leases, connection, router_info, status_text=status)
            if live_display:
                live_display.update(renderable)
        
        try:
            initial = self.ui.build_table([], connection, router_info, status_text="Starting scan...")
            with Live(initial, console=self.console, refresh_per_second=4, transient=False) as live:
                live_display = live
                discovered_leases, discovered_router_info = discover_hosts_managed(
                    connection.interface,
                    connection.gateway_ip,
                    connection.ip_address,
                    connection.netmask,
                    quick=quick,
                    on_update=on_update
                )
                if not router_info and discovered_router_info:
                    router_info = discovered_router_info
                # Final update with all discovered leases
                all_leases = self._merge_leases(router_leases, discovered_leases)
                live.update(self.ui.build_table(all_leases, connection, router_info, status_text="Scan complete"))
        except KeyboardInterrupt:
            interrupted = True
            self.console.print("\n[yellow]Scan interrupted — showing results found so far[/yellow]")
        
        # Step 4: Display final static table (only if interrupted, otherwise Live kept it)
        if interrupted and all_leases:
            self.ui.render_table(all_leases, connection, router_info)
        elif interrupted and not all_leases:
            self.console.print("[yellow]No DHCP leases found.[/yellow]")

        # Step 5: Explain limitation if router DHCP table was not accessible
        if not router_leases:
            self._explain_limitation()

        return 0 if not interrupted else 130

    def _try_router_unauthenticated(self, gateway_ip: str) -> tuple[List[DhcpLease], Optional[dict]]:
        """Try to get DHCP leases from router without credentials."""
        from airstrike.dhcptable.router import RouterProviderFactory
        provider = RouterProviderFactory.create(gateway_ip, RouterCredentials())
        
        if not provider:
            return [], None

        try:
            leases, err = provider.get_dhcp_leases()
            provider.close()
            if leases:
                self.ui.render_success(f"Retrieved {len(leases)} DHCP lease(s) from router (unauthenticated)")
                router_info = provider.get_router_info() if hasattr(provider, 'get_router_info') else {}
                return leases, router_info
            elif err:
                self.ui.render_info(f"Router unauthenticated access: {err}")
        except Exception as e:
            logger.debug(f"Unauthenticated router access failed: {e}")
        
        return [], None

    def _merge_leases(self, router_leases: List[DhcpLease], discovered_leases: List[DhcpLease]) -> List[DhcpLease]:
        """Merge router leases with discovered hosts. Router data takes precedence."""
        merged = {}
        
        # Add discovered hosts first
        for lease in discovered_leases:
            key = (lease.ip_address, lease.mac_address) if lease.mac_address else (lease.ip_address, "")
            merged[key] = lease
        
        # Overlay router leases (more authoritative)
        for lease in router_leases:
            key = (lease.ip_address, lease.mac_address) if lease.mac_address else (lease.ip_address, "")
            if key in merged:
                # Merge: keep router data but preserve discovered hostname if router has none
                existing = merged[key]
                for field in ['hostname', 'device_type', 'connection_type', 'status', 
                             'lease_time_remaining', 'vendor_class_id', 'client_id']:
                    router_val = getattr(lease, field)
                    existing_val = getattr(existing, field)
                    if router_val and not existing_val:
                        setattr(existing, field, router_val)
                existing.source = "router"
            else:
                merged[key] = lease
        
        return list(merged.values())

    def _explain_limitation(self) -> None:
        """Explain that the full router DHCP table requires authenticated access."""
        self.ui.render_warning(
            "Limitation: the router's complete DHCP lease table (including offline "
            "devices and lease status/timing) is only available through an "
            "authenticated admin session on the router."
        )
        self.ui.render_info(
            "The table above shows live hosts discovered passively/actively from this "
            "device (ARP, arp-scan, mDNS, SSDP) without router credentials. Offline "
            "devices with expired or idle leases cannot be detected this way."
        )

    def _get_validated_interface(self, interface_name: Optional[str]) -> Optional[NetworkConnection]:
        """Get and validate interface for dhcptable."""
        # Get available managed interfaces
        managed_interfaces = self.interface_manager.get_managed_interfaces()
        
        if not managed_interfaces:
            self.prompts.show_error("No wireless interfaces in managed mode found. dhcptable requires a managed mode Wi-Fi connection.")
            return None

        # If interface specified, validate it
        if interface_name:
            is_valid, error, iface = self.interface_manager.validate_interface_for_dhcptable(interface_name)
            if not is_valid:
                self.prompts.show_error(error)
                return None
            
            self.prompts.show_success(f"Using interface: {iface.name}")
        else:
            # Show selection prompt
            iface = self._select_interface(managed_interfaces)
            if not iface:
                return None

        # Get network connection details
        connection = self.interface_manager.get_network_connection(iface.name)
        if not connection:
            self.prompts.show_error(f"Interface {iface.name} is not connected to a Wi-Fi network or has no gateway.")
            return None

        if not connection.gateway_ip:
            self.prompts.show_error(f"Could not determine gateway for {iface.name}.")
            return None

        self.prompts.show_success(f"Connected to: {connection.ssid} (Gateway: {connection.gateway_ip})")
        return connection

    def _select_interface(self, interfaces: list[WirelessInterface]) -> Optional[WirelessInterface]:
        """Prompt user to select an interface."""
        if len(interfaces) == 1:
            self.prompts.show_success(f"Auto-selected: {interfaces[0].name} ({interfaces[0].chipset})")
            return interfaces[0]

        self.console.print()
        self.console.print("[bold]Available Managed Mode Interfaces:[/bold]")
        
        for idx, iface in enumerate(interfaces, 1):
            self.console.print(f"  [cyan]{idx}.[/cyan] {iface.name:10s} {iface.driver:15s} {iface.chipset:20s} Mode: {iface.current_mode}")
        
        from rich.prompt import IntPrompt
        while True:
            try:
                choice = IntPrompt.ask(
                    "\nSelect interface",
                    choices=[str(i) for i in range(1, len(interfaces) + 1)],
                    show_choices=False,
                )
                return interfaces[choice - 1]
            except (KeyboardInterrupt, EOFError):
                self.console.print("\n[yellow]Interface selection cancelled[/yellow]")
                return None
            except Exception:
                self.console.print("[red]Invalid selection[/red]")


def cmd_dhcptable(interface_name: Optional[str] = None, quick: bool = False) -> int:
    """Entry point for dhcptable command."""
    command = DhcpTableCommand()
    return command.run(interface_name, quick=quick)