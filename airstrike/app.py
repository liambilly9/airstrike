"""AirStrike application for AirStrike.

AirStrikeApp wires the core components and UI together and hosts
the network discovery, client discovery and global host discovery
sessions.
"""

import os
import threading
import time
from pathlib import Path
from typing import List, Optional

from rich.console import Console

from airstrike.core.tool_detection import detect_tools, ToolDetector
from airstrike.core.process_manager import ProcessManager
from airstrike.core.interface import InterfaceManager, WirelessInterface
from airstrike.core.monitor_mode import MonitorModeManager
from airstrike.core.network_scanner import NetworkScanner
from airstrike.core.client_scanner import ClientScanner
from airstrike.core.packet_capture import PacketCaptureManager
from airstrike.core.packet_analyzer import PacketAnalyzer
from airstrike.core.monitor_command import MonitorCommand, parse_monitor_command
from airstrike.core.cleanup import setup_signals, run_cleanup

from airstrike.ui.banner import print_banner, print_section_header, print_status
from airstrike.ui.network_table import NetworkTable
from airstrike.ui.client_table import ClientTable
from airstrike.ui.host_table import HostTable
from airstrike.ui.essid_panel import EssidRevealPanel
from airstrike.ui.prompts import AirStrikePrompts

from airstrike.parsers.airodump_parser import Network, Client

from airstrike.deauth_attack import DeauthAttackMixin
from airstrike.essid_reveal_flow import EssidRevealFlowMixin
from airstrike.monitor_session import MonitorSessionMixin

class AirStrikeApp(MonitorSessionMixin, DeauthAttackMixin, EssidRevealFlowMixin):
    """Main AirStrike application."""

    def __init__(self, console: Console = None):
        self.console = console or Console()
        self.prompts = AirStrikePrompts(self.console)
        
        # Core components
        self.tool_detector: Optional[ToolDetector] = None
        self.process_manager: Optional[ProcessManager] = None
        self.interface_manager: Optional[InterfaceManager] = None
        self.monitor_manager: Optional[MonitorModeManager] = None
        self.network_scanner: Optional[NetworkScanner] = None
        self.client_scanner: Optional[ClientScanner] = None
        self.packet_capture: Optional[PacketCaptureManager] = None
        self.packet_analyzer: Optional[PacketAnalyzer] = None
        
        # UI components
        self.network_table = NetworkTable(self.console)
        self.client_table = ClientTable(self.console)
        self.host_table = HostTable(self.console)
        self.essid_panel = EssidRevealPanel(self.console)
        
        # State
        self.selected_interface: Optional[WirelessInterface] = None
        self.monitor_interface: Optional[str] = None
        self.selected_network: Optional[Network] = None
        self.pending_monitor_command: Optional[MonitorCommand] = None
        self.kill_conflicts: bool = False
        self._client_refresh_running: bool = False
        self._client_refresh_thread: Optional[threading.Thread] = None
        self._monitor_refresh_running: bool = False
        self._monitor_refresh_thread: Optional[threading.Thread] = None
        self._host_refresh_running: bool = False
        self._host_refresh_thread: Optional[threading.Thread] = None

    def initialize(self) -> bool:
        """Initialize all components."""
        print_banner(self.console)
        
        # Check root privileges
        if os.geteuid() != 0:
            self.prompts.show_error("AirStrike requires root privileges. Run with sudo.")
            return False

        # Detect tools
        self.console.print("[cyan]Detecting wireless tools...[/cyan]")
        self.tool_detector = detect_tools()
        
        if not self.tool_detector.all_available():
            missing = self.tool_detector.get_missing_tools()
            self.prompts.show_error(f"Missing required tools: {', '.join(missing)}")
            self.console.print(self.tool_detector.get_install_guidance())
            return False
        
        self.console.print("[green]✓[/green] All required tools detected")
        self.console.print(self.tool_detector.get_summary())
        self.console.print()

        # Initialize core components
        self.process_manager = ProcessManager()
        self.interface_manager = InterfaceManager(self.process_manager)
        self.monitor_manager = MonitorModeManager(self.process_manager)
        self.network_scanner = NetworkScanner(self.process_manager)
        self.client_scanner = ClientScanner(self.process_manager, self.network_scanner)
        self.packet_capture = PacketCaptureManager(self.process_manager)
        self.packet_analyzer = PacketAnalyzer()

        # Setup signal handlers
        setup_signals()
        
        return True

    def detect_interfaces(self) -> List[WirelessInterface]:
        """Detect wireless interfaces."""
        self.console.print("[cyan]Detecting wireless interfaces...[/cyan]")
        interfaces = self.interface_manager.get_wireless_interfaces()
        
        if not interfaces:
            self.prompts.show_error("No wireless interfaces found")
            return []
        
        for iface in interfaces:
            status = "✓" if iface.monitor_mode_supported else "✗"
            self.console.print(f"  {status} {iface.name:10s} {iface.driver:15s} {iface.chipset:20s} Mode: {iface.current_mode}")
        
        return interfaces

    def select_and_setup_interface(self, interfaces: List[WirelessInterface], auto_confirm: bool = False) -> bool:
        """Select interface and setup monitor mode.
        
        Args:
            interfaces: List of available wireless interfaces
            auto_confirm: If True, skip confirmation prompts (used when interface explicitly provided)
        """
        self.selected_interface = self.prompts.select_interface(interfaces)
        if not self.selected_interface:
            return False

        # Check for conflicting processes if --kill flag
        if self.kill_conflicts:
            self.console.print("[cyan]Checking for conflicting processes...[/cyan]")
            result = self.monitor_manager.check_kill(confirm=False)
            if result.processes_killed:
                if not auto_confirm and not self.prompts.confirm_kill_processes(result.processes_killed):
                    return False
                result = self.monitor_manager.check_kill(confirm=False)

        # Start monitor mode
        if not auto_confirm and not self.prompts.confirm_monitor_mode(self.selected_interface.name):
            return False

        self.console.print(f"[cyan]Starting monitor mode on {self.selected_interface.name}...[/cyan]")
        result = self.monitor_manager.start_monitor_mode(
            self.selected_interface.name,
            kill_conflicts=self.kill_conflicts
        )

        if not result.success:
            self.prompts.show_error(f"Failed to start monitor mode: {result.message}")
            return False

        self.monitor_interface = result.monitor_interface
        self.prompts.show_success(f"Monitor mode enabled on {self.monitor_interface}")

        # Verify monitor mode
        if not self.monitor_manager.verify_monitor_mode(self.monitor_interface):
            self.prompts.show_warning("Could not verify monitor mode, but continuing...")

        return True

    def setup_interface_direct(self, interface_name: str, auto_confirm: bool = True) -> bool:
        """Setup a specific interface directly (bypassing selection prompt).
        
        Args:
            interface_name: Name of the interface (e.g., 'wlan0' or 'wlan0mon')
            auto_confirm: If True, skip all confirmation prompts
            
        Returns:
            True if monitor mode was successfully enabled
        """
        # Get the interface object
        iface = self.interface_manager.get_interface_by_name(interface_name)
        if not iface:
            self.prompts.show_error(f"Interface {interface_name} not found")
            return False
        
        self.selected_interface = iface
        
        # Check for conflicting processes if --kill flag
        if self.kill_conflicts:
            self.console.print("[cyan]Checking for conflicting processes...[/cyan]")
            result = self.monitor_manager.check_kill(confirm=False)
            if result.processes_killed:
                if not auto_confirm and not self.prompts.confirm_kill_processes(result.processes_killed):
                    return False
                result = self.monitor_manager.check_kill(confirm=False)

        # If already in monitor mode, use it directly
        if iface.current_mode == 'monitor':
            self.monitor_interface = iface.name
            self.prompts.show_success(f"Interface {iface.name} already in monitor mode")
            return True

        # Start monitor mode
        if not auto_confirm and not self.prompts.confirm_monitor_mode(iface.name):
            return False

        self.console.print(f"[cyan]Starting monitor mode on {iface.name}...[/cyan]")
        result = self.monitor_manager.start_monitor_mode(
            iface.name,
            kill_conflicts=self.kill_conflicts
        )

        if not result.success:
            self.prompts.show_error(f"Failed to start monitor mode: {result.message}")
            return False

        self.monitor_interface = result.monitor_interface
        self.prompts.show_success(f"Monitor mode enabled on {self.monitor_interface}")

        # Verify monitor mode
        if not self.monitor_manager.verify_monitor_mode(self.monitor_interface):
            self.prompts.show_warning("Could not verify monitor mode, but continuing...")

        return True

    def _stop_live_scan(self) -> None:
        """Stop live scan, refresh thread, and airodump process (idempotent)."""
        self._running_refresh = False
        if hasattr(self, '_refresh_thread'):
            self._refresh_thread.join(timeout=2.0)
        self.network_table.stop_live()
        self.network_scanner.stop_scan()

    def run_network_discovery(self, write_output: Optional[Path] = None, channel: Optional[int] = None) -> bool:
        """Run network discovery phase."""
        print_section_header(self.console, "NETWORK DISCOVERY", f"Interface: {self.monitor_interface}")

        # Setup UI
        self.network_table.set_interface_info(self.monitor_interface, "MONITOR")
        
        # Determine channels to scan
        channels = [channel] if channel else None
        channel_hop = channel is None
        
        # Start scan (no callback needed - background thread handles updates)
        try:
            session = self.network_scanner.start_scan(
                interface=self.monitor_interface,
                channel_hop=channel_hop,
                channels=channels,
                update_callback=None,
                write_output=write_output,
            )
        except Exception as e:
            self.prompts.show_error(f"Failed to start scan: {e}")
            return False

        # Start live display
        self.network_table.start_live(refresh_rate=2.0)

        # Start background refresh thread
        self._running_refresh = True
        def refresh_loop():
            while self._running_refresh:
                networks, _ = self.network_scanner.refresh()
                self.network_table.update_networks(networks)
                time.sleep(0.5)  # matches airodump-ng --write-interval 1 (refresh more frequently)
        
        import threading
        self._refresh_thread = threading.Thread(target=refresh_loop, daemon=True)
        self._refresh_thread.start()

        scan_active = True  # True = scan running; False = stopped by Ctrl+C

        try:
            # Wait for user selection
            while True:
                self.network_table.print_selection_prompt()
                
                # Refresh data only while scan is active
                if scan_active:
                    networks, _ = self.network_scanner.refresh()
                    self.network_table.update_networks(networks)
                
                try:
                    choice = self.prompts.get_input("", default="")
                except EOFError:
                    # Ctrl+D = quit entirely
                    break
                except KeyboardInterrupt:
                    # Ctrl+C handling
                    if scan_active:
                        # First Ctrl+C: stop scan, freeze table, re-prompt
                        self.prompts.show_info("Scan stopped. Enter a network ID from the table above (or 'q' to quit).")
                        self._stop_live_scan()
                        scan_active = False
                        continue
                    else:
                        # Second Ctrl+C: quit discovery
                        break
                
                if choice.lower() in ('q', 'quit', 'exit'):
                    break
                
                # Empty input just refreshes the live table (don't error)
                if choice == '':
                    continue
                
                # Handle -show at network level (AP-centered ESSID reveal)
                # Works even while scan is active or frozen
                if self.handle_show_command(choice):
                    continue
                
                # Handle AP client-monitoring syntax, e.g.
                # '2[1000] --protect AA:BB:CC:DD:EE:FF 11:22:33:44:55:66'.
                # Plain '<ID>' returns None here and is handled below unchanged.
                monitor_cmd = parse_monitor_command(choice)
                if monitor_cmd is not None:
                    if not monitor_cmd.valid:
                        # Never fall back to ordinary selection on invalid
                        # monitoring syntax.
                        self.prompts.show_error(monitor_cmd.error)
                        continue
                    network = self.network_scanner.parser.get_network_by_id(
                        monitor_cmd.network_index
                    )
                    if not network:
                        self.prompts.show_error("Invalid network ID")
                        continue
                    self.selected_network = network
                    self.network_table.set_selected(monitor_cmd.network_index)
                    self.network_table.print_network_details(network)
                    
                    if self.prompts.confirm_action(
                        f"Select {network.display_essid} ({network.bssid}) and start client monitoring?"
                    ):
                        self.pending_monitor_command = monitor_cmd
                        break
                    self.selected_network = None
                    continue
                
                try:
                    network_id = int(choice)
                    network = self.network_scanner.parser.get_network_by_id(network_id)
                    if network:
                        self.selected_network = network
                        self.network_table.set_selected(network_id)
                        self.network_table.print_network_details(network)
                        
                        if self.prompts.confirm_action(f"Select {network.display_essid} ({network.bssid})?"):
                            break
                    else:
                        self.prompts.show_error("Invalid network ID")
                except ValueError:
                    self.prompts.show_error("Please enter a number or '-show'")
                    
        finally:
            # Ensure scan is stopped
            if scan_active:
                self._stop_live_scan()

        return self.selected_network is not None

    def run_client_discovery(self) -> bool:
        """Run client discovery for selected network."""
        if not self.selected_network:
            return False

        print_section_header(self.console, "CLIENT DISCOVERY", 
                           f"Target: {self.selected_network.display_essid} ({self.selected_network.bssid})")

        self.client_table.set_target_network(self.selected_network)

        def update_callback(clients: List[Client]):
            self.client_table.update_clients(clients)

        try:
            session = self.client_scanner.start_client_scan(
                network=self.selected_network,
                interface=self.monitor_interface,
                update_callback=update_callback,
            )
        except Exception as e:
            self.prompts.show_error(f"Failed to start client scan: {e}")
            return False

        # Start live display
        self.client_table.start_live(refresh_rate=2.0)

        # Start background refresh thread
        self._client_refresh_running = True
        def client_refresh_loop():
            while self._client_refresh_running:
                clients = self.client_scanner.refresh()
                self.client_table.update_clients(clients)
                time.sleep(1.0)
        
        import threading
        self._client_refresh_thread = threading.Thread(target=client_refresh_loop, daemon=True)
        self._client_refresh_thread.start()

        scan_active = True  # True = scan running; False = stopped by Ctrl+C

        try:
            # Wait for user selection
            while True:
                self.client_table.print_selection_prompt(multi=True)
                
                # Refresh data only while scan is active (background thread handles updates)
                if scan_active:
                    clients = self.client_scanner.refresh()
                    self.client_table.update_clients(clients)
                
                try:
                    choice = self.prompts.get_input("", default="")
                except EOFError:
                    # Ctrl+D = quit entirely
                    break
                except KeyboardInterrupt:
                    # Ctrl+C handling
                    if scan_active:
                        # First Ctrl+C: stop scan, freeze table, re-prompt
                        self.prompts.show_info("Scan stopped. Enter client ID(s) from the table above (or 'q' to quit).")
                        self._stop_client_live_scan()
                        scan_active = False
                        continue
                    else:
                        # Second Ctrl+C: quit discovery
                        break
                
                if choice.lower() in ('q', 'quit', 'exit'):
                    break
                
                # Empty input just refreshes (don't quit)
                if choice == '':
                    continue
                
                # Use frozen client table data (works after scan stops)
                clients = list(self.client_table.clients)

                if not clients:
                    self.prompts.show_info("No clients found yet. Waiting...")
                    continue
                
                from airstrike.core.selection_parser import SelectionParser
                parser = SelectionParser(max_index=len(clients))
                result = parser.parse_client_selection(choice, len(clients))
                
                if result.valid:
                    self.client_table.print_confirmation(result, 
                        lambda idx: next((c.station_mac for c in clients if c.client_id == idx), f"Client {idx}"))
                    
                    if self.prompts.confirm_action("Proceed with passive analysis on selected clients?"):
                        self.run_passive_analysis(result, clients)
                        break
                else:
                    self.prompts.show_error(result.error)
                    
        finally:
            # Ensure scan is stopped
            if scan_active:
                self._stop_client_live_scan()
            else:
                self._stop_client_live_scan()

        return True

    def _stop_client_live_scan(self) -> None:
        """Stop client live scan, refresh thread, and airodump process (idempotent)."""
        self._client_refresh_running = False
        if hasattr(self, '_client_refresh_thread'):
            self._client_refresh_thread.join(timeout=2.0)
        self.client_table.stop_live()
        self.client_scanner.stop_client_scan()

    def print_analysis_results(self, results: dict) -> None:
        """Print packet analysis results."""
        print_section_header(self.console, "ANALYSIS RESULTS")
        
        self.console.print(f"Total Deauth Frames: [bold red]{results['total_deauth']}[/bold red]")
        self.console.print(f"Total Disassoc Frames: [bold red]{results['total_disassoc']}[/bold red]")
        self.console.print(f"Unique Clients Affected: [bold yellow]{results['unique_clients']}[/bold yellow]")
        self.console.print(f"Suspicious Clients: [bold red]{results['suspicious_clients']}[/bold red]")
        self.console.print()

        if results['client_reports']:
            self.console.print("[bold]Client Reports:[/bold]")
            for mac, report in results['client_reports'].items():
                status = "[bold red]SUSPICIOUS[/bold red]" if report.suspicious else "Normal"
                self.console.print(f"  {mac}: Deauth={report.deauth_count}, Disassoc={report.disassoc_count} - {status}")
                
                if report.deauth_events:
                    self.console.print(f"    Deauth reasons: {set(e.reason_code for e in report.deauth_events)}")
                if report.disassoc_events:
                    self.console.print(f"    Disassoc reasons: {set(e.reason_code for e in report.disassoc_events)}")

    def _stop_host_live_scan(self) -> None:
        """Stop host live scan and airodump process (idempotent)."""
        self._host_refresh_running = False
        if hasattr(self, '_host_refresh_thread') and self._host_refresh_thread is not None:
            self._host_refresh_thread.join(timeout=2.0)
        self.host_table.stop_live()
        self.network_scanner.stop_scan()

    def run_global_host_discovery(self, write_output: Optional[Path] = None, channel: Optional[int] = None,
                                 essid_filter: Optional[str] = None, bssid_filter: Optional[str] = None) -> bool:
        """Run global host/client discovery across all networks/channels."""
        print_section_header(self.console, "WIRELESS HOST DISCOVERY", f"Interface: {self.monitor_interface}")

        # Setup UI
        self.host_table.set_interface_info(self.monitor_interface, "MONITOR")
        
        # Determine channels to scan
        channels = [channel] if channel else None
        channel_hop = channel is None

        # Start scan (global - no BSSID filter, captures all clients on all networks)
        try:
            session = self.network_scanner.start_scan(
                interface=self.monitor_interface,
                channel_hop=channel_hop,
                channels=channels,
                update_callback=None,
                write_output=write_output,
            )
        except Exception as e:
            self.prompts.show_error(f"Failed to start scan: {e}")
            return False

        # Validate filters against initial scan data
        # Wait for airodump-ng to populate CSV and find matching networks
        import time
        initial_networks = []
        initial_clients = []
        matching_bssids = set()
        filter_error = None

        # Retry up to 10 times with 1 second delay to allow airodump-ng to capture the specific network
        # This is important because the card might be hopping channels
        max_attempts = 10 if (essid_filter or bssid_filter) else 3
        for attempt in range(max_attempts):
            initial_networks, initial_clients = self.network_scanner.refresh()
            
            matching_bssids = set()
            if essid_filter:
                for net in initial_networks:
                    if net.essid == essid_filter:
                        matching_bssids.add(net.bssid)
            elif bssid_filter:
                for net in initial_networks:
                    if net.bssid == bssid_filter:
                        matching_bssids.add(net.bssid)
                        break
            
            # If we found matches, or if we aren't filtering and found any networks, we're good
            if ( (essid_filter or bssid_filter) and matching_bssids ) or ( not essid_filter and not bssid_filter and initial_networks ):
                break
                
            # Faster sleep (0.5s) since write-interval is now 1s
            # If we have some data but not filtered target, wait less time
            if initial_networks:
                time.sleep(0.5)
            else:
                time.sleep(1.0)

        if essid_filter and not matching_bssids:
            filter_error = f"No access point found with ESSID: {essid_filter}"
        elif bssid_filter and not matching_bssids:
            filter_error = f"No access point found with BSSID: {bssid_filter}"

        if filter_error:
            self._stop_host_live_scan()
            self.prompts.show_error(filter_error)
            return False

        # If filters provided, set filter context in host table
        if essid_filter or bssid_filter:
            matching_aps = len(matching_bssids)
            # Count initial clients matching the filter
            matching_clients = [c for c in initial_clients if c.bssid in matching_bssids]
            self.host_table.set_filter_context(
                essid=essid_filter,
                bssid=bssid_filter,
                matching_aps=matching_aps,
                total_clients=len(matching_clients)
            )
            # Update with filtered initial data so first display is correct
            self.host_table.update_data(matching_clients, initial_networks)
        else:
            # No filters - update with all data
            self.host_table.update_data(initial_clients, initial_networks)

        # Start live display
        self.host_table.start_live(refresh_rate=2.0)

        # Start background refresh thread
        self._host_refresh_running = True
        def host_refresh_loop():
            while self._host_refresh_running:
                networks, clients = self.network_scanner.refresh()
                # Apply filtering if specified
                if essid_filter or bssid_filter:
                    # Build BSSID set from networks matching filter
                    filter_bssids = set()
                    if essid_filter:
                        for net in networks:
                            if net.essid == essid_filter:
                                filter_bssids.add(net.bssid)
                    elif bssid_filter:
                        for net in networks:
                            if net.bssid == bssid_filter:
                                filter_bssids.add(net.bssid)
                                break
                    # Filter clients by matching BSSIDs
                    filtered_clients = [c for c in clients if c.bssid in filter_bssids]
                    # Update filter context with current counts
                    self.host_table.set_filter_context(
                        essid=essid_filter,
                        bssid=bssid_filter,
                        matching_aps=len(filter_bssids),
                        total_clients=len(filtered_clients)
                    )
                    self.host_table.update_data(filtered_clients, networks)
                else:
                    self.host_table.update_data(clients, networks)
                time.sleep(0.5)  # matches airodump-ng --write-interval 1 (refresh more frequently)
        
        import threading
        self._host_refresh_thread = threading.Thread(target=host_refresh_loop, daemon=True)
        self._host_refresh_thread.start()

        scan_active = True  # True = scan running; False = stopped by Ctrl+C

        try:
            # Wait for user selection
            while True:
                self.host_table.print_selection_prompt(multi=True)
                
                # Refresh data only while scan is active (background thread handles updates)
                if scan_active:
                    networks, clients = self.network_scanner.refresh()
                    # Apply filtering if specified
                    if essid_filter or bssid_filter:
                        # Build BSSID set from networks matching filter
                        filter_bssids = set()
                        if essid_filter:
                            for net in networks:
                                if net.essid == essid_filter:
                                    filter_bssids.add(net.bssid)
                        elif bssid_filter:
                            for net in networks:
                                if net.bssid == bssid_filter:
                                    filter_bssids.add(net.bssid)
                                    break
                        # Filter clients by matching BSSIDs
                        filtered_clients = [c for c in clients if c.bssid in filter_bssids]
                        # Update filter context with current counts
                        self.host_table.set_filter_context(
                            essid=essid_filter,
                            bssid=bssid_filter,
                            matching_aps=len(filter_bssids),
                            total_clients=len(filtered_clients)
                        )
                        self.host_table.update_data(filtered_clients, networks)
                    else:
                        self.host_table.update_data(clients, networks)
                
                try:
                    choice = self.prompts.get_input("", default="")
                except EOFError:
                    # Ctrl+D = quit entirely
                    break
                except KeyboardInterrupt:
                    # Ctrl+C handling
                    if scan_active:
                        # First Ctrl+C: stop scan, freeze table, re-prompt
                        self.prompts.show_info("Scan stopped. Enter host ID(s) from the table above (or 'q' to quit).")
                        self._stop_host_live_scan()
                        scan_active = False
                        continue
                    else:
                        # Second Ctrl+C: quit discovery
                        break
                
                if choice.lower() in ('q', 'quit', 'exit'):
                    break
                
                # Empty input just refreshes (don't quit)
                if choice == '':
                    continue
                
                # Handle -show command (AP-centered ESSID reveal on host's network)
                if self.handle_show_command(choice):
                    continue
                
                # Use frozen host table data (works after scan stops)
                clients = list(self.host_table.clients)

                if not clients:
                    self.prompts.show_info("No hosts found yet. Waiting...")
                    continue
                
                from airstrike.core.selection_parser import SelectionParser
                parser = SelectionParser(max_index=len(clients))
                result = parser.parse_client_selection(choice, len(clients))
                
                if result.valid:
                    self.host_table.print_confirmation(result, 
                        lambda idx: next((c.station_mac for c in clients if c.client_id == idx), f"Host {idx}"))
                    
                    if self.prompts.confirm_action("Proceed with deauth attack on selected hosts?"):
                        # Launch deauth attack on selected hosts
                        self.run_deauth_on_hosts(result, clients)
                        break
                else:
                    self.prompts.show_error(result.error)
                    
        finally:
            # Ensure scan is stopped
            if scan_active:
                self._stop_host_live_scan()
            else:
                self._stop_host_live_scan()

        return True

    def cleanup(self) -> None:
        """Cleanup resources."""
        self.console.print("\n[cyan]Cleaning up...[/cyan]")
        
        # Stop monitor mode
        if self.monitor_interface and self.selected_interface:
            self.monitor_manager.stop_monitor_mode(self.selected_interface.name)
            self.prompts.show_success(f"Monitor mode stopped on {self.selected_interface.name}")

        # Cleanup processes
        self.process_manager.cleanup_all()
        
        # Run global cleanup
        run_cleanup()
        
        self.prompts.show_success("Cleanup complete")
