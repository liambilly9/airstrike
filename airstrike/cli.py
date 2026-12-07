"""Command-line interface for AirStrike.

Argument parsing, command functions, the no-argument interactive
menu and the main() entry point.
"""

import argparse
import logging
from pathlib import Path

from rich.console import Console

from airstrike.app import AirStrikeApp
from airstrike.core.tool_detection import detect_tools
from airstrike.ui.banner import print_banner
from airstrike.dhcptable.command import cmd_dhcptable

logger = logging.getLogger(__name__)

def create_parser() -> argparse.ArgumentParser:
    """Create command line argument parser."""
    parser = argparse.ArgumentParser(
        prog="airstrike",
        description="AirStrike - Kali Linux Wireless Security Auditing Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo airstrike listwifi              # Start network discovery
  sudo airstrike listwifi wlan0        # Auto-enable monitor mode on wlan0
  sudo airstrike listhosts wlan0 -c 6  # Discover hosts on channel 6
  sudo airstrike listclients -i wlan0mon --write hosts.csv
  airstrike --check-tools              # Check tool availability
  airstrike --version                  # Show version
        """
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version="AirStrike 1.0.0"
    )
    
    parser.add_argument(
        "--check-tools",
        action="store_true",
        help="Check availability of required tools and exit"
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # listwifi command (with alias listwifis)
    listwifi_parser = subparsers.add_parser(
        "listwifi",
        aliases=["listwifis"],
        help="Discover wireless networks (APs)"
    )
    listwifi_parser.add_argument(
        "interface_pos",
        nargs="?",
        metavar="INTERFACE",
        help="Wireless interface (e.g., wlan0 or wlan0mon). If managed, auto-enables monitor mode without prompt."
    )
    listwifi_parser.add_argument(
        "--kill",
        action="store_true",
        help="Run 'airmon-ng check kill' before starting monitor mode"
    )
    listwifi_parser.add_argument(
        "--interface", "-i",
        dest="interface_opt",
        metavar="INTERFACE",
        help="Wireless interface to use (alternative to positional argument)"
    )
    listwifi_parser.add_argument(
        "--channel", "-c",
        type=int,
        help="Specific channel to scan (default: hop all channels)"
    )
    listwifi_parser.add_argument(
        "--no-client-scan",
        action="store_true",
        help="Skip client discovery phase"
    )
    listwifi_parser.add_argument(
        "--write", "-w",
        metavar="FILE",
        help="Write scan results to CSV file (default: no persistent output)"
    )
    
    # listhosts command (with alias listclients)
    listhosts_parser = subparsers.add_parser(
        "listhosts",
        aliases=["listclients"],
        help="Discover wireless client devices (stations/hosts) across all networks"
    )
    listhosts_parser.add_argument(
        "interface_pos",
        nargs="?",
        metavar="INTERFACE",
        help="Wireless interface (e.g., wlan0 or wlan0mon). If managed, auto-enables monitor mode without prompt."
    )
    listhosts_parser.add_argument(
        "--kill",
        action="store_true",
        help="Run 'airmon-ng check kill' before starting monitor mode"
    )
    listhosts_parser.add_argument(
        "--interface", "-i",
        dest="interface_opt",
        metavar="INTERFACE",
        help="Wireless interface to use (alternative to positional argument)"
    )
    listhosts_parser.add_argument(
        "--channel", "-c",
        type=int,
        help="Specific channel to scan (default: hop all channels)"
    )
    listhosts_parser.add_argument(
        "--write", "-w",
        metavar="FILE",
        help="Write scan results to CSV file (default: no persistent output)"
    )
    # Filtering arguments (mutually exclusive)
    filter_group = listhosts_parser.add_mutually_exclusive_group()
    filter_group.add_argument(
        "--essid", "-e",
        metavar="ESSID",
        help="Filter hosts by access point ESSID (exact match)"
    )
    filter_group.add_argument(
        "--bssid", "-b",
        metavar="BSSID",
        help="Filter hosts by access point BSSID (exact match, case-insensitive)"
    )
    
    # dhcptable command
    dhcptable_parser = subparsers.add_parser(
        "dhcptable",
        help="Display DHCP lease information for devices on the connected network (no router credentials needed)"
    )
    dhcptable_parser.add_argument(
        "interface_pos",
        nargs="?",
        metavar="INTERFACE",
        help="Wireless interface in managed mode (e.g., wlan0). If omitted, shows selection prompt."
    )
    dhcptable_parser.add_argument(
        "--interface", "-i",
        dest="interface_opt",
        metavar="INTERFACE",
        help="Wireless interface to use (alternative to positional argument)"
    )
    dhcptable_parser.add_argument(
        "--quick", "-q",
        action="store_true",
        help="Quick mode: only use ARP table and arp-scan (skip mDNS, SSDP, ping sweep)"
    )
    
    return parser


def cmd_check_tools(args) -> int:
    """Check tools command."""
    console = Console()
    print_banner(console)
    
    detector = detect_tools()
    console.print(detector.get_summary())
    console.print()
    
    if detector.all_available():
        console.print("[bold green]All required tools are available![/bold green]")
        return 0
    else:
        console.print("[bold red]Missing tools detected:[/bold red]")
        console.print(detector.get_install_guidance())
        return 1


def cmd_listwifi(args) -> int:
    """List WiFi networks command."""
    app = AirStrikeApp()
    app.kill_conflicts = args.kill
    
    if not app.initialize():
        return 1
    
    try:
        # Detect interfaces
        interfaces = app.detect_interfaces()
        if not interfaces:
            return 1
        
        # Determine interface from positional or --interface argument
        interface_name = getattr(args, 'interface_opt', None) or getattr(args, 'interface_pos', None)
        
        # Setup interface
        if interface_name:
            iface = app.interface_manager.get_interface_by_name(interface_name)
            if not iface:
                app.prompts.show_error(f"Interface {interface_name} not found")
                return 1
            # Direct setup without confirmation prompts
            if not app.setup_interface_direct(interface_name, auto_confirm=True):
                return 1
        else:
            # Select and setup interface with prompts
            if not app.select_and_setup_interface(interfaces, auto_confirm=False):
                return 1
        
        # Parse write output path if specified
        write_output = None
        if args.write:
            write_output = Path(args.write)
        
        # Parse channel if specified
        channel = args.channel if hasattr(args, 'channel') and args.channel else None
        
        # Run network discovery
        if not app.run_network_discovery(write_output=write_output, channel=channel):
            return 1
        
        # AP client-monitoring session if a monitoring command was entered
        monitor_cmd = app.pending_monitor_command
        if monitor_cmd is not None and monitor_cmd.is_monitoring:
            app.run_client_monitoring(monitor_cmd)
        elif not args.no_client_scan:
            # Run client discovery (unless skipped)
            app.run_client_discovery()
        
        return 0
        
    except KeyboardInterrupt:
        app.console.print("\n[yellow]Interrupted by user[/yellow]")
        return 130
    except Exception as e:
        logger.exception("Unhandled error")
        app.prompts.show_error(f"Unexpected error: {e}")
        return 1
    finally:
        app.cleanup()


def cmd_listhosts(args) -> int:
    """List wireless hosts/clients command (global discovery)."""
    from airstrike.core.validation import validate_mac_address
    
    app = AirStrikeApp()
    app.kill_conflicts = args.kill
    
    if not app.initialize():
        return 1
    
    # Validate and normalize BSSID if provided
    bssid_filter = None
    if getattr(args, 'bssid', None):
        try:
            bssid_filter = validate_mac_address(args.bssid)
        except ValueError as e:
            app.prompts.show_error(str(e))
            return 1
    
    essid_filter = getattr(args, 'essid', None)
    
    try:
        # Detect interfaces
        interfaces = app.detect_interfaces()
        if not interfaces:
            return 1
        
        # Determine interface from positional or --interface argument
        interface_name = getattr(args, 'interface_opt', None) or getattr(args, 'interface_pos', None)
        
        # Setup interface
        if interface_name:
            iface = app.interface_manager.get_interface_by_name(interface_name)
            if not iface:
                app.prompts.show_error(f"Interface {interface_name} not found")
                return 1
            # Direct setup without confirmation prompts
            if not app.setup_interface_direct(interface_name, auto_confirm=True):
                return 1
        else:
            # Select and setup interface with prompts
            if not app.select_and_setup_interface(interfaces, auto_confirm=False):
                return 1
        
        # Parse write output path if specified
        write_output = None
        if args.write:
            write_output = Path(args.write)
        
        # Parse channel if specified
        channel = args.channel if hasattr(args, 'channel') and args.channel else None
        
        # Run global host discovery with filters
        if not app.run_global_host_discovery(
            write_output=write_output, 
            channel=channel,
            essid_filter=essid_filter,
            bssid_filter=bssid_filter
        ):
            return 1
        
        return 0
        
    except KeyboardInterrupt:
        app.console.print("\n[yellow]Interrupted by user[/yellow]")
        return 130
    except Exception as e:
        logger.exception("Unhandled error")
        app.prompts.show_error(f"Unexpected error: {e}")
        return 1
    finally:
        app.cleanup()


def cmd_dhcptable(args) -> int:
    """Display router DHCP lease table command."""
    from airstrike.dhcptable.command import cmd_dhcptable as run_dhcptable
    interface_name = getattr(args, 'interface_opt', None) or getattr(args, 'interface_pos', None)
    quick = getattr(args, 'quick', False)
    return run_dhcptable(interface_name, quick=quick)


def cmd_interactive_menu() -> int:
    """No command given: offer an interactive command menu instead of help."""
    from airstrike.ui.banner import print_banner

    console = Console()
    print_banner(console)
    console.print("[bold]Choose an operation:[/bold]")
    console.print("  [cyan]1.[/cyan] listwifi    — Discover wireless networks (APs)")
    console.print(
        "  [cyan]2.[/cyan] listhosts   — Discover wireless client devices "
        "(stations/hosts) across all networks"
    )
    console.print(
        "  [cyan]3.[/cyan] dhcptable   — Display DHCP lease info for devices "
        "on the connected network (no router credentials needed)"
    )
    console.print("  [cyan]q.[/cyan] Quit")

    parser = create_parser()
    while True:
        try:
            choice = console.input(
                "\n[bold cyan]Select an option [1/2/3/q]:[/bold cyan] "
            ).strip().lower()
        except (KeyboardInterrupt, EOFError):
            console.print()
            return 0

        if choice in ("q", "0", "quit", "exit"):
            return 0
        if choice == "1":
            return cmd_listwifi(parser.parse_args(["listwifi"]))
        if choice == "2":
            return cmd_listhosts(parser.parse_args(["listhosts"]))
        if choice == "3":
            return cmd_dhcptable(parser.parse_args(["dhcptable"]))
        console.print("[red]Invalid option — choose 1, 2, 3 or q[/red]")


def main() -> int:
    """Main entry point."""
    parser = create_parser()
    args = parser.parse_args()

    if args.check_tools:
        return cmd_check_tools(args)

    if args.command in ("listwifi", "listwifis"):
        return cmd_listwifi(args)

    if args.command in ("listhosts", "listclients"):
        return cmd_listhosts(args)

    if args.command == "dhcptable":
        return cmd_dhcptable(args)

    # No command specified: interactive menu
    return cmd_interactive_menu()
