"""Parser for airodump-ng CSV output."""

import csv
import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from datetime import datetime
from pathlib import Path
import logging


logger = logging.getLogger(__name__)


@dataclass
class Network:
    """Represents a discovered wireless network."""
    bssid: str
    essid: str
    channel: int
    power: int
    encryption: str
    cipher: str
    auth: str
    first_seen: datetime
    last_seen: datetime
    stations_count: int = 0
    wps: str = ""
    manufacturer: str = ""
    network_id: int = 0  # Display ID for selection
    id_length: Optional[int] = None

    def __post_init__(self):
        # Normalize hidden ESSID and extract length if encoded in essid
        # (airodump sometimes writes "<length:  N>" into the ESSID field for hidden networks)
        if not self.essid or self.essid.startswith('<length:') or self.essid == '<hidden>':
            if self.essid and self.essid.startswith('<length:'):
                m = re.match(r'^<length:\s*(\d+)>$', self.essid)
                if m:
                    try:
                        val = int(m.group(1))
                        if val > 0 and (self.id_length is None or self.id_length == 0):
                            self.id_length = val
                    except ValueError:
                        pass
            self.essid = "<hidden>"
        # Normalize power
        if isinstance(self.power, str):
            try:
                self.power = int(self.power)
            except ValueError:
                self.power = 0

    @property
    def is_hidden(self) -> bool:
        """True when the network's ESSID is not visible in the scan."""
        return (
            not self.essid
            or self.essid == "<hidden>"
            or self.essid.startswith("<hidden")
            or self.essid.startswith("<length:")
        )

    @property
    def display_essid(self) -> str:
        """Formatted ESSID for display in UI tables and prompts."""
        # Visible ESSID: render exactly as-is
        if self.essid and self.essid != "<hidden>" and not self.essid.startswith("<length:"):
            return self.essid
        # Hidden ESSID with known positive length
        if self.id_length is not None and self.id_length > 0:
            return f"<hidden:~{self.id_length}>"
        # Hidden ESSID with unknown or zero length
        return "<hidden:length unknown>"


@dataclass
class Client:
    """Represents a discovered wireless client."""
    station_mac: str
    bssid: str
    power: int
    packets: int
    first_seen: datetime
    last_seen: datetime
    client_id: int = 0
    ip_address: str = ""
    hostname: str = ""
    manufacturer: str = ""
    rate: str = ""
    lost: int = 0
    frames: int = 0
    notes: str = ""
    probes: str = ""

    def __post_init__(self):
        if isinstance(self.power, str):
            try:
                self.power = int(self.power)
            except ValueError:
                self.power = 0
        if isinstance(self.packets, str):
            try:
                self.packets = int(self.packets)
            except ValueError:
                self.packets = 0
        if isinstance(self.lost, str):
            try:
                self.lost = int(self.lost)
            except ValueError:
                self.lost = 0
        if isinstance(self.frames, str):
            try:
                self.frames = int(self.frames)
            except ValueError:
                self.frames = 0


class AirodumpCSVParser:
    """Parses airodump-ng CSV output files."""

    def __init__(self):
        self.networks: Dict[str, Network] = {}
        self.clients: Dict[str, Client] = {}
        self._network_order: List[str] = []
        self._client_order: List[str] = []

    def parse_file(self, csv_path: Path) -> tuple[List[Network], List[Client]]:
        """Parse airodump-ng CSV file."""
        self.networks.clear()
        self.clients.clear()
        self._network_order.clear()
        self._client_order.clear()

        if not csv_path.exists():
            logger.warning(f"CSV file not found: {csv_path}")
            return [], []

        try:
            with open(csv_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except Exception as e:
            logger.error(f"Failed to read CSV file: {e}")
            return [], []

        # Split into network and client sections
        lines = content.split('\n')
        
        # Find section boundaries
        network_section = []
        client_section = []
        current_section = "network"
        
        for line in lines:
            if line.strip().lower().startswith('station mac'):
                current_section = "client"
                client_section.append(line)
                continue
            if current_section == "network":
                network_section.append(line)
            else:
                client_section.append(line)

        self._parse_networks(network_section)
        self._parse_clients(client_section)

        # Assign display IDs
        for idx, bssid in enumerate(self._network_order, 1):
            self.networks[bssid].network_id = idx
        
        for idx, mac in enumerate(self._client_order, 1):
            self.clients[mac].client_id = idx

        return list(self.networks.values()), list(self.clients.values())

    def _parse_networks(self, lines: List[str]) -> None:
        """Parse network section of CSV."""
        if not lines:
            return

        # Find header (case-insensitive)
        header_idx = -1
        for i, line in enumerate(lines):
            if 'bssid' in line.lower() and ('first time seen' in line.lower() or 'channel' in line.lower()):
                header_idx = i
                break

        if header_idx == -1:
            logger.warning("Could not find network header in CSV")
            return

        # Parse with csv reader
        try:
            reader = csv.DictReader(lines[header_idx:])
            
            # Create case-insensitive field mapping.
            # Real airodump-ng CSV headers contain spaces after commas
            # (e.g. "BSSID, First time seen, ..."), so strip each name.
            fieldnames_lower = {name.strip().lower(): name for name in reader.fieldnames} if reader.fieldnames else {}
            
            # Field name aliases for airodump-ng CSV (varies by version)
            FIELD_ALIASES = {
                'essid': ['essid'],
                'channel': ['channel', 'ch'],
                'power': ['power', 'pwr', 'rssi'],
                'privacy': ['privacy', 'encryption', 'enc'],
                'cipher': ['cipher'],
                'auth': ['auth', 'authentication'],
                'first_time_seen': ['first time seen', 'first_seen'],
                'last_time_seen': ['last time seen', 'last_seen'],
                '# beacons': ['# beacons', 'beacons'],
                '# iv': ['# iv', 'iv', '#iv'],
                'lan_ip': ['lan ip', 'lan_ip'],
                'id_length': ['id-length', 'id_length'],
                'wps': ['wps'],
                'manufacturer': ['manufacturer', 'mfg'],
                'bssid': ['bssid'],
                'station_mac': ['station mac'],
                '# packets': ['# packets', 'packets'],
            }
            
            def get_field(row, key, default=''):
                # Try primary key and aliases
                for alias in FIELD_ALIASES.get(key.lower(), [key]):
                    actual_key = fieldnames_lower.get(alias.lower())
                    if actual_key and row.get(actual_key, '') != '':
                        return row[actual_key]
                return default
            
            for row in reader:
                if not get_field(row, 'BSSID') or get_field(row, 'BSSID').strip() == '':
                    continue
                
                bssid = get_field(row, 'BSSID').strip().upper()
                if bssid == '(not associated)':
                    continue

                # Parse fields
                essid = get_field(row, 'essid').strip()
                if essid.startswith('"') and essid.endswith('"'):
                    essid = essid[1:-1]
                
                try:
                    channel = int(get_field(row, 'channel', '0').strip() or '0')
                except ValueError:
                    channel = 0

                try:
                    power = int(get_field(row, 'power', '0').strip() or '0')
                except ValueError:
                    power = 0

                encryption = get_field(row, 'privacy', '').strip()
                cipher = get_field(row, 'cipher', '').strip()
                auth = get_field(row, 'auth', '').strip()

                # Parse timestamps
                first_seen = self._parse_timestamp(get_field(row, 'first_time_seen', ''))
                last_seen = self._parse_timestamp(get_field(row, 'last_time_seen', ''))

                # Parse ID-length (hidden ESSID length)
                id_length_raw = get_field(row, 'id_length', '').strip()
                id_length: Optional[int] = None
                if id_length_raw:
                    try:
                        id_length = int(id_length_raw)
                    except (ValueError, TypeError):
                        id_length = None

                # Station count starts at 0 and is populated exclusively
                # from the client section: each STATION row whose BSSID
                # matches this AP increments the count (see _parse_clients).
                stations = 0

                network = Network(
                    bssid=bssid,
                    essid=essid,
                    channel=channel,
                    power=power,
                    encryption=encryption,
                    cipher=cipher,
                    auth=auth,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    stations_count=stations,
                    wps=get_field(row, 'wps', '').strip(),
                    manufacturer=get_field(row, 'manufacturer', '').strip(),
                    id_length=id_length,
                )

                # OUI fallback for APs too (CSV manufacturer often missing).
                if not network.manufacturer:
                    from airstrike.core.oui_lookup import lookup_vendor

                    network.manufacturer = lookup_vendor(bssid)

                self.networks[bssid] = network
                self._network_order.append(bssid)

        except Exception as e:
            logger.error(f"Error parsing network section: {e}")

    def _parse_clients(self, lines: List[str]) -> None:
        """Parse client section of CSV."""
        if not lines:
            return

        # Find header (case-insensitive)
        header_idx = -1
        for i, line in enumerate(lines):
            if 'station mac' in line.lower():
                header_idx = i
                break

        if header_idx == -1:
            return

        try:
            reader = csv.DictReader(lines[header_idx:])
            
            # Create case-insensitive field mapping (strip header whitespace)
            fieldnames_lower = {name.strip().lower(): name for name in reader.fieldnames} if reader.fieldnames else {}
            
            # Field name aliases for client section
            CLIENT_FIELD_ALIASES = {
                'station_mac': ['station mac'],
                'bssid': ['bssid'],
                'power': ['power', 'pwr', 'rssi'],
                '# packets': ['# packets', 'packets'],
                'first_time_seen': ['first time seen', 'first_seen'],
                'last_time_seen': ['last time seen', 'last_seen'],
                'manufacturer': ['manufacturer', 'mfg'],
                'rate': ['rate'],
                'lost': ['lost'],
                'frames': ['frames'],
                'notes': ['notes'],
                'probes': ['probes', 'probed essids'],
            }
            
            def get_field(row, key, default=''):
                for alias in CLIENT_FIELD_ALIASES.get(key.lower(), [key]):
                    actual_key = fieldnames_lower.get(alias.lower())
                    if actual_key and row.get(actual_key, '') != '':
                        return row[actual_key]
                return default
            
            for row in reader:
                station_mac = get_field(row, 'station_mac').strip().upper()
                if not station_mac or station_mac == '(not associated)':
                    continue

                bssid = get_field(row, 'bssid').strip().upper()
                
                try:
                    power = int(get_field(row, 'power', '0').strip() or '0')
                except ValueError:
                    power = 0

                try:
                    packets = int(get_field(row, '# packets', '0').strip() or '0')
                except ValueError:
                    packets = 0

                first_seen = self._parse_timestamp(get_field(row, 'first_time_seen', ''))
                last_seen = self._parse_timestamp(get_field(row, 'last_time_seen', ''))

                client = Client(
                    station_mac=station_mac,
                    bssid=bssid,
                    power=power,
                    packets=packets,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    manufacturer=get_field(row, 'manufacturer', '').strip(),
                    rate=get_field(row, 'rate', '').strip(),
                    lost=int(get_field(row, 'lost', '0').strip() or '0') if get_field(row, 'lost', '0').strip().isdigit() else 0,
                    frames=int(get_field(row, 'frames', '0').strip() or '0') if get_field(row, 'frames', '0').strip().isdigit() else 0,
                    notes=get_field(row, 'notes', '').strip(),
                    probes=get_field(row, 'probes', '').strip(),
                )

                # OUI fallback: airodump's CSV often lacks the manufacturer
                # column (its OUI file is frequently missing), so resolve it
                # ourselves from the locally installed IEEE database.
                # Imported lazily to avoid a circular import
                # (core/__init__ imports modules that import this parser).
                if not client.manufacturer:
                    from airstrike.core.oui_lookup import lookup_vendor

                    client.manufacturer = lookup_vendor(station_mac)

                self.clients[station_mac] = client
                self._client_order.append(station_mac)

                # Update network station count
                if bssid in self.networks:
                    self.networks[bssid].stations_count += 1

        except Exception as e:
            logger.error(f"Error parsing client section: {e}")

    def _parse_timestamp(self, ts_str: str) -> datetime:
        """Parse timestamp string from airodump-ng."""
        if not ts_str:
            return datetime.now()
        
        # Format: 2024-01-15 10:30:45
        try:
            return datetime.strptime(ts_str.strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
        
        # Try other formats
        formats = [
            "%Y-%m-%d %H:%M:%S.%f",
            "%m/%d/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
        ]
        
        for fmt in formats:
            try:
                return datetime.strptime(ts_str.strip(), fmt)
            except ValueError:
                continue
        
        return datetime.now()

    def get_network_by_id(self, network_id: int) -> Optional[Network]:
        """Get network by display ID."""
        for network in self.networks.values():
            if network.network_id == network_id:
                return network
        return None

    def get_client_by_id(self, client_id: int) -> Optional[Client]:
        """Get client by display ID."""
        for client in self.clients.values():
            if client.client_id == client_id:
                return client
        return None

    def get_clients_for_network(self, bssid: str) -> List[Client]:
        """Get all clients associated with a network."""
        return [c for c in self.clients.values() if c.bssid.upper() == bssid.upper()]

    def update_from_file(self, csv_path: Path) -> tuple[List[Network], List[Client]]:
        """Update networks and clients from latest CSV dump."""
        return self.parse_file(csv_path)


class AirodumpLiveParser:
    """Parses live airodump-ng output for real-time updates."""

    def __init__(self):
        self.parser = AirodumpCSVParser()
        self._current_csv: Optional[Path] = None

    def set_output_file(self, csv_path: Path) -> None:
        """Set the CSV output file to monitor."""
        self._current_csv = csv_path

    def refresh(self) -> tuple[List[Network], List[Client]]:
        """Refresh data from CSV file."""
        if self._current_csv:
            # airodump-ng may create files like prefix-01.csv, prefix-02.csv, etc.
            # Find the most recent matching CSV file.
            parent = self._current_csv.parent
            prefix = self._current_csv.stem  # e.g. "scan_wlan0mon_1234567890-01"
            # Strip the trailing -01, -02 etc to get the base prefix
            base_prefix = '-'.join(prefix.split('-')[:-1]) if '-' in prefix else prefix
            csv_files = list(parent.glob(f"{base_prefix}*.csv"))
            if csv_files:
                # Use the most recently modified file
                latest_csv = max(csv_files, key=lambda p: p.stat().st_mtime)
                return self.parser.parse_file(latest_csv)
        return [], []

    def get_networks(self) -> List[Network]:
        """Get current networks."""
        return list(self.parser.networks.values())

    def get_clients(self) -> List[Client]:
        """Get current clients."""
        return list(self.parser.clients.values())

    def get_network_by_id(self, network_id: int) -> Optional[Network]:
        """Get network by display ID."""
        return self.parser.get_network_by_id(network_id)