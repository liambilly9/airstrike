"""Device enrichment for DHCP leases.

Handles manufacturer lookup via OUI database and supplementary identification.
"""

from typing import Optional
from dataclasses import dataclass

from airstrike.core.oui_lookup import get_oui_lookup, lookup_vendor
from airstrike.dhcptable.router import DhcpLease


@dataclass
class EnrichedDevice:
    """DHCP lease enriched with manufacturer and identification data."""
    lease: DhcpLease
    manufacturer_short: str = ""
    manufacturer_full: str = ""
    is_randomized_mac: bool = False
    oui_lookup_source: str = ""

    def __post_init__(self):
        self._enrich()

    def _enrich(self) -> None:
        """Enrich the lease with OUI lookup."""
        oui_lookup = get_oui_lookup()
        short, full, is_randomized = oui_lookup.lookup(self.lease.mac_address)
        self.manufacturer_short = short
        self.manufacturer_full = full
        self.is_randomized_mac = is_randomized
        self.oui_lookup_source = oui_lookup.source_used or ""


class DeviceEnricher:
    """Enriches DHCP leases with manufacturer and device identification."""

    def __init__(self):
        self.oui_lookup = get_oui_lookup()

    def enrich(self, lease: DhcpLease) -> EnrichedDevice:
        """Enrich a single lease."""
        return EnrichedDevice(lease=lease)

    def enrich_all(self, leases: list[DhcpLease]) -> list[EnrichedDevice]:
        """Enrich multiple leases."""
        return [self.enrich(lease) for lease in leases]

    def get_manufacturer(self, mac: str) -> tuple[str, str, bool]:
        """Get manufacturer info for a MAC address.
        
        Returns:
            (short_name, full_name, is_randomized)
        """
        return self.oui_lookup.lookup(mac)

    def get_manufacturer_short(self, mac: str) -> str:
        """Get short manufacturer name for display."""
        return self.oui_lookup.lookup_short(mac)


def enrich_lease_for_display(lease: DhcpLease) -> dict:
    """Enrich a lease and return display-ready dictionary.
    
    Returns dict with all fields needed for table display.
    """
    enriched = DeviceEnricher().enrich(lease)
    
    # Determine display manufacturer. Prefer manufacturer obtained from live
    # device probing (DIAL/UPnP/mDNS), fall back to OUI database lookup.
    manufacturer = getattr(lease, 'manufacturer', '')
    if not manufacturer:
        manufacturer = enriched.manufacturer_short
    if not manufacturer and enriched.manufacturer_full:
        manufacturer = enriched.manufacturer_full
    if not manufacturer:
        manufacturer = "UNKNOWN"
    if enriched.is_randomized_mac:
        manufacturer = "Randomized MAC"

    # Determine display hostname - never substitute manufacturer for hostname
    hostname = lease.hostname if lease.hostname else "—"

    # Determine device type - preserve router's original string
    device_type = lease.device_type if lease.device_type else "—"

    # Determine connection type
    conn_type = lease.connection_type if lease.connection_type else "—"

    # Determine status
    status = lease.status if lease.status else "—"

    # Determine lease info
    lease_info = lease.lease_time_remaining if lease.lease_time_remaining else "—"

    return {
        "ip_address": lease.ip_address,
        "mac_address": lease.mac_address,
        "hostname": hostname,
        "manufacturer": manufacturer,
        "device_type": device_type,
        "connection_type": conn_type,
        "status": status,
        "lease_info": lease_info,
        "vendor_class_id": lease.vendor_class_id if lease.vendor_class_id else "—",
        "client_id": lease.client_id if lease.client_id else "—",
        "source": lease.source,
        "is_randomized": enriched.is_randomized_mac,
    }