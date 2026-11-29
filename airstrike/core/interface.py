"""Wireless interface detection and management."""

import subprocess
import re
from dataclasses import dataclass
from typing import List, Optional, Dict
from pathlib import Path
import logging


logger = logging.getLogger(__name__)


@dataclass
class WirelessInterface:
    """Information about a wireless interface."""
    name: str
    phy: str
    driver: str
    chipset: str
    monitor_mode_supported: bool = False
    current_mode: str = "unknown"
    is_up: bool = False
    mac_address: str = ""
    capabilities: List[str] = None

    def __post_init__(self):
        if self.capabilities is None:
            self.capabilities = []


class InterfaceManager:
    """Manages wireless interface detection and state."""

    def __init__(self, process_manager=None):
        self.process_manager = process_manager

    def get_wireless_interfaces(self) -> List[WirelessInterface]:
        """Get all wireless interfaces using iw and ip."""
        interfaces = []
        
        # Get physical devices and their interfaces from iw
        phy_interfaces = self._get_phy_interfaces()
        
        # Get interface details from ip
        ip_interfaces = self._get_ip_interfaces()
        
        # Get rfkill state
        rfkill_state = self._get_rfkill_state()
        
        for iface_name, phy_info in phy_interfaces.items():
            # Skip virtual P2P interfaces defensively (they are not usable
            # for monitor mode and confuse airmon-ng).
            if iface_name.startswith('p2p-'):
                continue

            iface = WirelessInterface(
                name=iface_name,
                phy=phy_info.get('phy', ''),
                driver=phy_info.get('driver', ''),
                chipset=phy_info.get('chipset', ''),
            )
            
            # Add ip info
            if iface_name in ip_interfaces:
                ip_info = ip_interfaces[iface_name]
                iface.mac_address = ip_info.get('mac', '')
                iface.is_up = ip_info.get('up', False)
                iface.current_mode = ip_info.get('mode', 'unknown')

            # Prefer the interface type reported by iw (managed/monitor)
            # over the 'unknown' placeholder from ip -br link.
            if phy_info.get('type'):
                iface.current_mode = phy_info['type'].lower()
            
            # Add rfkill state
            if iface_name in rfkill_state:
                iface.is_up = iface.is_up and not rfkill_state[iface_name].get('blocked', False)
            
            # Check monitor mode support
            # If already in monitor mode, it's supported by definition
            if iface.current_mode == 'monitor':
                iface.monitor_mode_supported = True
            else:
                iface.monitor_mode_supported = self._check_monitor_mode_support(iface.name)
            
            interfaces.append(iface)
        
        return interfaces

    def _get_phy_interfaces(self) -> Dict[str, Dict]:
        """Get physical wireless devices and their interfaces using iw."""
        result = {}
        try:
            output = subprocess.run(
                ["iw", "dev"],
                capture_output=True,
                text=True,
                timeout=5
            ).stdout
            
            current_phy = None
            current_iface = None
            iface_info = {}
            
            for line in output.split('\n'):
                line = line.strip()
                if line.startswith('phy#'):
                    current_phy = line.split('#')[1].split()[0]
                elif 'Unnamed/non-netdev' in line:
                    # Unnamed block has type info (e.g. "type P2P-device")
                    # but belongs to no named interface. Commit any pending
                    # interface first, then reset so the unnamed type info
                    # is not attributed to the previous named interface.
                    if current_iface and iface_info:
                        result[current_iface] = iface_info
                    current_iface = None
                    iface_info = {}
                elif line.startswith('Interface '):
                    if current_iface and iface_info:
                        result[current_iface] = iface_info
                    current_iface = line.split()[1]
                    iface_info = {'phy': current_phy}
                elif line.startswith('type '):
                    iface_info['type'] = line.split()[1]
                elif line.startswith('driver '):
                    iface_info['driver'] = line.split()[1]
                elif line.startswith('hwaddr '):
                    iface_info['mac'] = line.split()[1]
                elif 'txpower' in line.lower():
                    # Get chipset info from txpower line if available
                    pass
            
            if current_iface and iface_info:
                result[current_iface] = iface_info

            # Filter out virtual interfaces that cannot be used for monitor
            # mode: P2P (Wi-Fi Direct) virtual interfaces created by
            # wpa_supplicant (p2p-wlan0-*), and any other non-physical
            # interface types.
            result = {
                name: info for name, info in result.items()
                if not name.startswith('p2p-')
                and not info.get('type', '').lower().startswith('p2p')
            }

        except Exception as e:
            logger.warning(f"Failed to get phy interfaces: {e}")

        return result

    def _get_ip_interfaces(self) -> Dict[str, Dict]:
        """Get interface details using ip command."""
        result = {}
        try:
            output = subprocess.run(
                ["ip", "-br", "link", "show"],
                capture_output=True,
                text=True,
                timeout=5
            ).stdout
            
            for line in output.split('\n'):
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    name = parts[0]
                    state = parts[1]
                    mac = parts[2] if len(parts) > 2 else ''
                    result[name] = {
                        'up': state == 'UP',
                        'mac': mac,
                        'mode': 'unknown',  # Will be determined from iw
                    }
        except Exception as e:
            logger.warning(f"Failed to get ip interfaces: {e}")
        
        return result

    def _get_rfkill_state(self) -> Dict[str, Dict]:
        """Get rfkill block state for wireless interfaces."""
        result = {}
        try:
            output = subprocess.run(
                ["rfkill", "list"],
                capture_output=True,
                text=True,
                timeout=5
            ).stdout
            
            current_idx = None
            current_type = None
            current_name = None
            soft_blocked = False
            hard_blocked = False
            
            for line in output.split('\n'):
                line = line.strip()
                if line and line[0].isdigit() and ':' in line:
                    if current_name:
                        result[current_name] = {
                            'soft_blocked': soft_blocked,
                            'hard_blocked': hard_blocked,
                            'blocked': soft_blocked or hard_blocked,
                            'type': current_type,
                        }
                    parts = line.split(':')
                    current_idx = parts[0].strip()
                    rest = parts[1].strip()
                    # Parse: "name type"
                    rest_parts = rest.split()
                    current_name = rest_parts[0]
                    current_type = rest_parts[1] if len(rest_parts) > 1 else ''
                    soft_blocked = False
                    hard_blocked = False
                elif 'Soft blocked:' in line:
                    soft_blocked = 'yes' in line.lower()
                elif 'Hard blocked:' in line:
                    hard_blocked = 'yes' in line.lower()
            
            if current_name:
                result[current_name] = {
                    'soft_blocked': soft_blocked,
                    'hard_blocked': hard_blocked,
                    'blocked': soft_blocked or hard_blocked,
                    'type': current_type,
                }
        except Exception as e:
            logger.warning(f"Failed to get rfkill state: {e}")
        
        return result

    def _check_monitor_mode_support(self, iface: str) -> bool:
        """Check if interface supports monitor mode."""
        try:
            output = subprocess.run(
                ["iw", "phy", f"phy{self._get_phy_index(iface)}", "info"],
                capture_output=True,
                text=True,
                timeout=5
            ).stdout
            
            # Look for monitor mode in supported interface modes
            in_modes = False
            for line in output.split('\n'):
                line = line.strip()
                if 'Supported interface modes:' in line:
                    in_modes = True
                elif in_modes and line.startswith('*'):
                    if 'monitor' in line.lower():
                        return True
                elif in_modes and not line.startswith('*'):
                    in_modes = False
        except Exception:
            pass
        return False

    def _get_phy_index(self, iface: str) -> str:
        """Get phy index for an interface."""
        try:
            output = subprocess.run(
                ["iw", "dev", iface, "info"],
                capture_output=True,
                text=True,
                timeout=5
            ).stdout
            for line in output.split('\n'):
                if line.strip().startswith('phy#'):
                    return line.strip().split('#')[1].split()[0]
        except Exception:
            pass
        return "0"

    def get_interface_by_name(self, name: str) -> Optional[WirelessInterface]:
        """Get a specific interface by name."""
        for iface in self.get_wireless_interfaces():
            if iface.name == name:
                return iface
        return None

    def get_monitor_capable_interfaces(self) -> List[WirelessInterface]:
        """Get interfaces that support monitor mode."""
        return [i for i in self.get_wireless_interfaces() if i.monitor_mode_supported]

    def is_interface_up(self, name: str) -> bool:
        """Check if interface is up."""
        iface = self.get_interface_by_name(name)
        return iface.is_up if iface else False

    def get_interface_mode(self, name: str) -> str:
        """Get current mode of interface."""
        iface = self.get_interface_by_name(name)
        return iface.current_mode if iface else "unknown"