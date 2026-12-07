"""Status handling for DHCP lease devices.

Interprets connection and lease status from router data.
"""

from enum import Enum
from dataclasses import dataclass
from typing import Optional
import time

from airstrike.dhcptable.router import DhcpLease


class DeviceStatus(Enum):
    """Device connection status."""
    ONLINE = "Online"
    OFFLINE = "Offline"
    UNKNOWN = "Unknown"


class LeaseStatus(Enum):
    """DHCP lease status."""
    ACTIVE = "Active"
    EXPIRED = "Expired"
    EXPIRING_SOON = "Expiring Soon"
    UNKNOWN = "Unknown"


@dataclass
class StatusInfo:
    """Combined status information for a device."""
    device_status: DeviceStatus = DeviceStatus.UNKNOWN
    lease_status: LeaseStatus = LeaseStatus.UNKNOWN
    is_reachable: bool = False  # Based on active probing if available
    last_seen: str = ""  # Human-readable last seen time
    confidence: str = "low"  # low, medium, high


class StatusInterpreter:
    """Interprets device and lease status from router data."""

    def __init__(self):
        pass

    def interpret(self, lease: DhcpLease, probe_result: Optional[bool] = None) -> StatusInfo:
        """Interpret status from lease data and optional probe result."""
        info = StatusInfo()

        # Device status from router
        info.device_status = self._interpret_device_status(lease.status)
        
        # Lease status from router
        info.lease_status = self._interpret_lease_status(lease.lease_time_remaining, lease.expires_at)
        
        # If we have probe result, use it to validate
        if probe_result is not None:
            info.is_reachable = probe_result
            if probe_result and info.device_status == DeviceStatus.OFFLINE:
                # Router says offline but we can reach it - likely online
                info.device_status = DeviceStatus.ONLINE
                info.confidence = "medium"
            elif not probe_result and info.device_status == DeviceStatus.ONLINE:
                # Router says online but we can't reach it - could be firewall or truly offline
                info.confidence = "low"
            else:
                info.confidence = "high"
        else:
            # No probe - rely on router data
            info.confidence = "medium" if lease.source == "router" else "low"

        return info

    def _interpret_device_status(self, status_str: str) -> DeviceStatus:
        """Interpret device status from router status string."""
        if not status_str:
            return DeviceStatus.UNKNOWN
        
        status_lower = status_str.lower()
        if any(kw in status_lower for kw in ['online', 'active', 'connected', 'reachable', 'up']):
            return DeviceStatus.ONLINE
        elif any(kw in status_lower for kw in ['offline', 'inactive', 'disconnected', 'unreachable', 'down']):
            return DeviceStatus.OFFLINE
        return DeviceStatus.UNKNOWN

    def _interpret_lease_status(self, lease_time: str, expires_at: str) -> LeaseStatus:
        """Interpret lease status from time remaining or expiry."""
        if not lease_time and not expires_at:
            return LeaseStatus.UNKNOWN
        
        # Check for expired indicators
        if lease_time:
            lease_lower = lease_time.lower()
            if any(kw in lease_lower for kw in ['expired', '0', 'zero', 'none', 'infinite']):
                if 'infinite' in lease_lower:
                    return LeaseStatus.ACTIVE  # Infinite lease
                return LeaseStatus.EXPIRED
            if any(kw in lease_lower for kw in ['min', 'sec']) and not any(kw in lease_lower for kw in ['hour', 'day']):
                return LeaseStatus.EXPIRING_SOON
        
        # Parse expires_at if available
        if expires_at:
            try:
                from datetime import datetime
                expiry = datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
                now = datetime.now(expiry.tzinfo) if expiry.tzinfo else datetime.now()
                if expiry < now:
                    return LeaseStatus.EXPIRED
                diff = (expiry - now).total_seconds()
                if diff < 3600:  # Less than 1 hour
                    return LeaseStatus.EXPIRING_SOON
            except Exception:
                pass
        
        return LeaseStatus.ACTIVE

    def format_status_for_display(self, info: StatusInfo) -> str:
        """Format status info for table display."""
        parts = []
        
        # Device status
        if info.device_status != DeviceStatus.UNKNOWN:
            parts.append(info.device_status.value)
        
        # Lease status if different from device status
        if info.lease_status != LeaseStatus.UNKNOWN:
            if info.lease_status == LeaseStatus.EXPIRED:
                parts.append("(Lease Expired)")
            elif info.lease_status == LeaseStatus.EXPIRING_SOON:
                parts.append("(Lease Expiring Soon)")
        
        return " ".join(parts) if parts else "Unknown"

    def format_lease_info(self, lease: DhcpLease) -> str:
        """Format lease information for display."""
        parts = []
        
        if lease.lease_time_remaining:
            parts.append(lease.lease_time_remaining)
        
        if lease.expires_at:
            try:
                from datetime import datetime
                expiry = datetime.fromisoformat(lease.expires_at.replace('Z', '+00:00'))
                parts.append(f"expires {expiry.strftime('%Y-%m-%d %H:%M')}")
            except Exception:
                if lease.expires_at not in parts:
                    parts.append(lease.expires_at)
        
        if lease.vendor_class_id:
            parts.append(f"vendor:{lease.vendor_class_id}")
        
        return " | ".join(parts) if parts else "—"