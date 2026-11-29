"""Monitor mode management using airmon-ng."""

import subprocess
import re
import time
from dataclasses import dataclass
from typing import Optional, List, Tuple
from pathlib import Path
import logging


logger = logging.getLogger(__name__)


@dataclass
class MonitorModeResult:
    """Result of monitor mode operation."""
    success: bool
    original_interface: str
    monitor_interface: str
    message: str
    processes_killed: List[str] = None

    def __post_init__(self):
        if self.processes_killed is None:
            self.processes_killed = []


class MonitorModeManager:
    """Manages monitor mode initialization using airmon-ng."""

    def __init__(self, process_manager=None):
        self.process_manager = process_manager
        self._active_monitor_interfaces: dict = {}  # original -> monitor

    def check_kill(self, confirm: bool = True) -> MonitorModeResult:
        """Run airmon-ng check kill to stop interfering processes."""
        if confirm:
            # First check what would be killed
            check_result = self._run_airmon_check()
            if not check_result:
                return MonitorModeResult(
                    success=True,
                    original_interface="",
                    monitor_interface="",
                    message="No interfering processes found",
                    processes_killed=[]
                )
            
            # In a real implementation, we'd prompt for confirmation
            # For now, we'll log and proceed
            logger.info(f"Processes that would be stopped: {check_result}")
        
        # Run airmon-ng check kill
        try:
            result = subprocess.run(
                ["airmon-ng", "check", "kill"],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            killed = []
            for line in result.stdout.split('\n'):
                if 'Killing' in line or 'Stopping' in line:
                    killed.append(line.strip())
            
            return MonitorModeResult(
                success=result.returncode == 0,
                original_interface="",
                monitor_interface="",
                message=result.stdout + result.stderr,
                processes_killed=killed
            )
        except Exception as e:
            return MonitorModeResult(
                success=False,
                original_interface="",
                monitor_interface="",
                message=f"Failed to run airmon-ng check kill: {e}"
            )

    def _run_airmon_check(self) -> List[str]:
        """Run airmon-ng check to see what processes would be killed."""
        try:
            result = subprocess.run(
                ["airmon-ng", "check"],
                capture_output=True,
                text=True,
                timeout=10
            )
            processes = []
            for line in result.stdout.split('\n'):
                if line.strip() and not line.startswith('Found') and not line.startswith('Process'):
                    processes.append(line.strip())
            return processes
        except Exception:
            return []

    def start_monitor_mode(self, interface: str, kill_conflicts: bool = False) -> MonitorModeResult:
        """Start monitor mode on an interface using airmon-ng."""
        if kill_conflicts:
            self.check_kill(confirm=False)
        
        # Get current interface state before starting
        original_name = interface
        
        try:
            # Run airmon-ng start
            result = subprocess.run(
                ["airmon-ng", "start", interface],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            monitor_interface = self._parse_monitor_interface(result.stdout, interface)
            
            if monitor_interface and self._interface_exists(monitor_interface):
                self._active_monitor_interfaces[original_name] = monitor_interface
                logger.info(f"Monitor mode started: {interface} -> {monitor_interface}")
                return MonitorModeResult(
                    success=True,
                    original_interface=original_name,
                    monitor_interface=monitor_interface,
                    message=result.stdout
                )
            else:
                # Check if interface was renamed (some drivers don't create new interface)
                # Check if the original interface is now in monitor mode
                if self._is_monitor_mode(interface):
                    self._active_monitor_interfaces[original_name] = interface
                    return MonitorModeResult(
                        success=True,
                        original_interface=original_name,
                        monitor_interface=interface,
                        message=f"{interface} is now in monitor mode (no new interface created)"
                    )
                
                return MonitorModeResult(
                    success=False,
                    original_interface=original_name,
                    monitor_interface="",
                    message=f"Failed to start monitor mode: {result.stderr}"
                )
                
        except subprocess.TimeoutExpired:
            return MonitorModeResult(
                success=False,
                original_interface=original_name,
                monitor_interface="",
                message="Timeout starting monitor mode"
            )
        except Exception as e:
            return MonitorModeResult(
                success=False,
                original_interface=original_name,
                monitor_interface="",
                message=f"Error starting monitor mode: {e}"
            )

    def stop_monitor_mode(self, original_interface: str) -> MonitorModeResult:
        """Stop monitor mode and restore original interface."""
        monitor_interface = self._active_monitor_interfaces.get(original_interface)
        
        if not monitor_interface:
            # Try to find it
            monitor_interface = self._find_monitor_interface(original_interface)
        
        if not monitor_interface:
            return MonitorModeResult(
                success=False,
                original_interface=original_interface,
                monitor_interface="",
                message=f"No active monitor interface found for {original_interface}"
            )
        
        try:
            result = subprocess.run(
                ["airmon-ng", "stop", monitor_interface],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            success = result.returncode == 0
            if success:
                del self._active_monitor_interfaces[original_interface]
                logger.info(f"Monitor mode stopped: {monitor_interface} -> {original_interface}")
            
            return MonitorModeResult(
                success=success,
                original_interface=original_interface,
                monitor_interface=monitor_interface,
                message=result.stdout + result.stderr
            )
        except Exception as e:
            return MonitorModeResult(
                success=False,
                original_interface=original_interface,
                monitor_interface=monitor_interface,
                message=f"Error stopping monitor mode: {e}"
            )

    def _parse_monitor_interface(self, output: str, original: str) -> Optional[str]:
        """Parse airmon-ng output to find the monitor interface name."""
        # Look for patterns like:
        #   "(monitor mode enabled on wlan0mon)"              (older airmon-ng)
        #   "(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)"  (current airmon-ng)
        #   "wlan0mon (monitor mode enabled)"                 (some drivers)
        patterns = [
            r'\(monitor mode enabled on ([\w.\-]+)\)',
            r'monitor mode vif enabled for \[[^\]]+\]\S+ on \[[^\]]+\]([\w.\-]+)',
            r'([\w.\-]+mon\d*)\s+\(monitor mode enabled\)',
            r'Interface\s+([\w.\-]+)\s+\(monitor mode',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, output)
            if match:
                candidate = match.group(1)
                # Never accept a virtual P2P interface as the monitor iface
                if candidate.startswith('p2p-'):
                    continue
                return candidate
        
        # Some drivers just rename the interface
        # Check for common patterns
        for candidate in [f"{original}mon", f"{original}mon0", f"{original}mon1", "mon0"]:
            if self._interface_exists(candidate):
                return candidate
        
        return None

    def _interface_exists(self, name: str) -> bool:
        """Check if an interface exists."""
        try:
            result = subprocess.run(
                ["ip", "link", "show", name],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False

    def _is_monitor_mode(self, interface: str) -> bool:
        """Check if interface is in monitor mode."""
        try:
            result = subprocess.run(
                ["iw", "dev", interface, "info"],
                capture_output=True,
                text=True,
                timeout=5
            )
            for line in result.stdout.split('\n'):
                if 'type monitor' in line.lower():
                    return True
        except Exception:
            pass
        return False

    def _find_monitor_interface(self, original: str) -> Optional[str]:
        """Find monitor interface associated with original."""
        # Check active tracking
        if original in self._active_monitor_interfaces:
            return self._active_monitor_interfaces[original]
        
        # Check for common naming patterns
        for suffix in ['mon', 'mon0', 'mon1']:
            candidate = f"{original}{suffix}"
            if self._interface_exists(candidate) and self._is_monitor_mode(candidate):
                return candidate
        
        return None

    def get_monitor_interface(self, original: str) -> Optional[str]:
        """Get the monitor interface for an original interface."""
        return self._active_monitor_interfaces.get(original) or self._find_monitor_interface(original)

    def verify_monitor_mode(self, interface: str) -> bool:
        """Verify interface is in monitor mode."""
        return self._is_monitor_mode(interface)

    def cleanup_all(self) -> None:
        """Stop all active monitor modes."""
        for original in list(self._active_monitor_interfaces.keys()):
            self.stop_monitor_mode(original)