"""DHCP lease parser and normalizer.

Extracts and normalizes lease records from various router formats.
"""

import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

from airstrike.dhcptable.router import DhcpLease


@dataclass
class ParseResult:
    """Result of DHCP lease parsing."""
    leases: List[DhcpLease] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    source: str = "unknown"


class DhcpLeaseParser:
    """Parses and normalizes DHCP lease data from various sources."""

    def __init__(self):
        self.mac_pattern = re.compile(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$')
        self.ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')

    def parse_router_response(self, data: Any, source: str = "router") -> ParseResult:
        """Parse DHCP leases from router response (HTML, JSON, etc.)."""
        result = ParseResult(source=source)

        if isinstance(data, list):
            result.leases = self._parse_lease_list(data, source)
        elif isinstance(data, dict):
            result.leases = self._parse_lease_dict(data, source)
        elif isinstance(data, str):
            result.leases = self._parse_lease_text(data, source)
        else:
            result.errors.append(f"Unsupported data type: {type(data)}")

        # Normalize all leases
        for lease in result.leases:
            self._normalize_lease(lease)

        return result

    def _parse_lease_list(self, data: List[Any], source: str) -> List[DhcpLease]:
        """Parse list of lease objects."""
        leases = []
        for item in data:
            if isinstance(item, dict):
                lease = self._dict_to_lease(item, source)
                if lease:
                    leases.append(lease)
            elif isinstance(item, DhcpLease):
                leases.append(item)
        return leases

    def _parse_lease_dict(self, data: Dict[str, Any], source: str) -> List[DhcpLease]:
        """Parse dictionary containing lease data."""
        # Try common keys
        for key in ['leases', 'data', 'list', 'clients', 'devices', 'dhcp']:
            if key in data and isinstance(data[key], list):
                return self._parse_lease_list(data[key], source)
        
        # Single lease object
        lease = self._dict_to_lease(data, source)
        return [lease] if lease else []

    def _parse_lease_text(self, text: str, source: str) -> List[DhcpLease]:
        """Parse lease data from text (e.g., CLI output)."""
        leases = []
        
        # Try to parse as dnsmasq lease format
        # Format: timestamp mac ip hostname client_id
        for line in text.strip().split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) >= 4:
                try:
                    # dnsmasq format: expires mac ip hostname [client_id]
                    # expires can be timestamp or "infinite"
                    mac = parts[1]
                    ip = parts[2]
                    hostname = parts[3] if parts[3] != '*' else ''
                    client_id = parts[4] if len(parts) > 4 else ''
                    
                    if self.mac_pattern.match(mac) and self.ip_pattern.match(ip):
                        lease = DhcpLease(
                            ip_address=ip,
                            mac_address=mac.upper(),
                            hostname=hostname,
                            client_id=client_id,
                            source=source
                        )
                        leases.append(lease)
                except Exception:
                    continue
        
        return leases

    def _dict_to_lease(self, data: Dict[str, Any], source: str) -> Optional[DhcpLease]:
        """Convert dictionary to DhcpLease with flexible key matching."""
        # Field mapping with common variations
        field_map = {
            'ip_address': ['ip', 'ipaddress', 'ip_address', 'address', 'IPAddress', 'IP'],
            'mac_address': ['mac', 'macaddress', 'mac_address', 'hardware', 'MACAddress', 'MAC'],
            'hostname': ['hostname', 'host_name', 'name', 'host', 'HostName', 'Host'],
            'device_type': ['devicetype', 'device_type', 'type', 'DeviceType', 'Type'],
            'connection_type': ['connectiontype', 'connection_type', 'conn_type', 'interface', 'port', 'ConnectionType'],
            'status': ['status', 'state', 'Status', 'State'],
            'lease_time_remaining': ['leasetime', 'lease_time', 'lease', 'time', 'remain', 'expires', 'LeaseTime'],
            'expires_at': ['expiresat', 'expires_at', 'expiry', 'ExpiresAt'],
            'vendor_class_id': ['vendorclassid', 'vendor_class_id', 'vendor', 'option60', 'VendorClassID'],
            'client_id': ['clientid', 'client_id', 'client', 'option61', 'ClientID'],
        }

        extracted = {}
        for field, keys in field_map.items():
            for key in keys:
                if key in data and data[key]:
                    extracted[field] = str(data[key]).strip()
                    break

        ip = extracted.get('ip_address', '')
        mac = extracted.get('mac_address', '')

        if not self._is_valid_ip(ip) or not self._is_valid_mac(mac):
            return None

        lease = DhcpLease(
            ip_address=ip,
            mac_address=mac.upper(),
            hostname=extracted.get('hostname', ''),
            device_type=extracted.get('device_type', ''),
            connection_type=extracted.get('connection_type', ''),
            status=extracted.get('status', ''),
            lease_time_remaining=extracted.get('lease_time_remaining', ''),
            expires_at=extracted.get('expires_at', ''),
            vendor_class_id=extracted.get('vendor_class_id', ''),
            client_id=extracted.get('client_id', ''),
            source=source
        )
        return lease

    def _normalize_lease(self, lease: DhcpLease) -> None:
        """Normalize lease fields."""
        # Normalize MAC
        lease.mac_address = lease.mac_address.upper().replace('-', ':')
        
        # Clean hostname
        if lease.hostname in ('--', '-', '*', 'unknown', ''):
            lease.hostname = ''
        
        # Clean device_type
        if lease.device_type in ('--', '-', 'unknown', ''):
            lease.device_type = ''
        
        # Normalize connection type
        lease.connection_type = self._normalize_connection_type(lease.connection_type)
        
        # Normalize status
        lease.status = self._normalize_status(lease.status)

    def _normalize_connection_type(self, conn_type: str) -> str:
        """Normalize connection type."""
        if not conn_type:
            return ""
        conn_type = conn_type.lower()
        if any(kw in conn_type for kw in ['wireless', 'wifi', 'wlan', 'ssid', '802.11']):
            return "Wi-Fi"
        elif any(kw in conn_type for kw in ['ethernet', 'lan', 'wired', 'cable', 'rj45']):
            return "Ethernet"
        return conn_type.capitalize()

    def _normalize_status(self, status: str) -> str:
        """Normalize status."""
        if not status:
            return ""
        status = status.lower()
        if any(kw in status for kw in ['online', 'active', 'connected', 'reachable']):
            return "Online"
        elif any(kw in status for kw in ['offline', 'inactive', 'disconnected', 'unreachable', 'expired']):
            return "Offline"
        return status.capitalize()

    def _is_valid_mac(self, mac: str) -> bool:
        return bool(self.mac_pattern.match(mac))

    def _is_valid_ip(self, ip: str) -> bool:
        if not self.ip_pattern.match(ip):
            return False
        parts = ip.split('.')
        return all(0 <= int(p) <= 255 for p in parts)

    def merge_leases(self, *lease_lists: List[DhcpLease]) -> List[DhcpLease]:
        """Merge multiple lease lists, deduplicating by (IP, MAC)."""
        seen = {}
        for leases in lease_lists:
            for lease in leases:
                key = (lease.ip_address, lease.mac_address)
                if key not in seen:
                    seen[key] = lease
                else:
                    # Merge information - prefer non-empty fields
                    existing = seen[key]
                    for field in ['hostname', 'device_type', 'connection_type', 'status', 
                                 'lease_time_remaining', 'vendor_class_id', 'client_id']:
                        if not getattr(existing, field) and getattr(lease, field):
                            setattr(existing, field, getattr(lease, field))
                    # Prefer router source over passive
                    if lease.source == 'router' and existing.source != 'router':
                        existing.source = 'router'
        return list(seen.values())