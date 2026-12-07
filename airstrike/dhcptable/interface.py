"""Interface selection and validation for dhcptable command.

Reuses AirStrike's existing interface detection but adds validation
for managed mode and Wi-Fi connection requirements.
"""

import subprocess
import logging
from dataclasses import dataclass
from typing import List, Optional

from airstrike.core.interface import InterfaceManager, WirelessInterface

logger = logging.getLogger(__name__)


@dataclass
class NetworkConnection:
    """Information about the current network connection."""
    interface: str
    ssid: str
    bssid: str
    gateway_ip: str
    ip_address: str
    netmask: str
    is_connected: bool = True


class DhcpTableInterfaceManager:
    """Manages interface selection and validation for dhcptable."""

    def __init__(self, process_manager=None):
        self.interface_manager = InterfaceManager(process_manager)

    def get_managed_interfaces(self) -> List[WirelessInterface]:
        """Get all wireless interfaces that are currently in managed mode and UP."""
        all_interfaces = self.interface_manager.get_wireless_interfaces()
        managed = []
        for iface in all_interfaces:
            if iface.current_mode == 'managed' and iface.is_up:
                managed.append(iface)
        return managed

    def get_interface_by_name(self, name: str) -> Optional[WirelessInterface]:
        """Get a specific interface by name."""
        return self.interface_manager.get_interface_by_name(name)

    def validate_interface_for_dhcptable(self, iface_name: str) -> tuple[bool, str, Optional[WirelessInterface]]:
        """Validate that an interface is suitable for dhcptable.
        
        Returns:
            (is_valid, error_message, interface_object)
        """
        iface = self.get_interface_by_name(iface_name)
        if not iface:
            return False, f"Interface {iface_name} not found", None

        if not iface.is_up:
            return False, f"Interface {iface_name} is not up", None

        if iface.current_mode != 'managed':
            return False, f"Interface {iface_name} is in {iface.current_mode} mode, not managed mode. dhcptable requires a managed mode connection.", None

        return True, "", iface

    def get_network_connection(self, iface_name: str) -> Optional[NetworkConnection]:
        """Get current network connection details for an interface."""
        try:
            # Get IP address and netmask
            ip_output = subprocess.run(
                ["ip", "-br", "addr", "show", "dev", iface_name],
                capture_output=True, text=True, timeout=5
            ).stdout.strip()
            
            ip_address = ""
            netmask = ""
            for line in ip_output.split('\n'):
                parts = line.split()
                if len(parts) >= 3 and parts[0] == iface_name:
                    # Format: iface_name STATE IP/CIDR ...
                    ip_cidr = parts[2]
                    if '/' in ip_cidr:
                        ip_address, cidr = ip_cidr.split('/')
                        netmask = self._cidr_to_netmask(int(cidr))
                    break

            # Get gateway
            gateway_ip = self._get_default_gateway(iface_name)
            
            # Get Wi-Fi connection info (SSID, BSSID)
            ssid, bssid = self._get_wifi_connection_info(iface_name)

            if not gateway_ip:
                return None

            return NetworkConnection(
                interface=iface_name,
                ssid=ssid,
                bssid=bssid,
                gateway_ip=gateway_ip,
                ip_address=ip_address,
                netmask=netmask,
                is_connected=True
            )
        except Exception as e:
            logger.warning(f"Failed to get network connection for {iface_name}: {e}")
            return None

    def _get_default_gateway(self, iface_name: str) -> str:
        """Get default gateway IP for interface."""
        try:
            output = subprocess.run(
                ["ip", "route", "show", "default", "dev", iface_name],
                capture_output=True, text=True, timeout=5
            ).stdout.strip()
            for line in output.split('\n'):
                if line.startswith('default via'):
                    parts = line.split()
                    if len(parts) >= 3:
                        return parts[2]
        except Exception:
            pass
        return ""

    def _get_wifi_connection_info(self, iface_name: str) -> tuple[str, str]:
        """Get SSID and BSSID for connected Wi-Fi network."""
        ssid = ""
        bssid = ""
        try:
            # Try iw dev <iface> link
            output = subprocess.run(
                ["iw", "dev", iface_name, "link"],
                capture_output=True, text=True, timeout=5
            ).stdout.strip()
            
            for line in output.split('\n'):
                line = line.strip()
                if line.startswith('SSID:'):
                    ssid = line.split(':', 1)[1].strip()
                elif line.startswith('BSSID:'):
                    bssid = line.split(':', 1)[1].strip()
        except Exception:
            pass
        return ssid, bssid

    def _cidr_to_netmask(self, cidr: int) -> str:
        """Convert CIDR to netmask."""
        mask = (0xffffffff << (32 - cidr)) & 0xffffffff
        return ".".join(str((mask >> (8 * i)) & 0xff) for i in [3, 2, 1, 0])