"""Packet analysis for deauthentication/disassociation frame detection."""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from datetime import datetime
from collections import defaultdict
from pathlib import Path
import logging

try:
    from scapy.all import (
        rdpcap, Dot11, Dot11Deauth, Dot11Disas, Dot11Addr3,
        RadioTap, sniff, conf
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

logger = logging.getLogger(__name__)


@dataclass
class DeauthEvent:
    """Represents a detected deauthentication frame."""
    timestamp: datetime
    source_mac: str
    dest_mac: str
    bssid: str
    reason_code: int
    packet_number: int
    signal_strength: Optional[int] = None


@dataclass
class DisassocEvent:
    """Represents a detected disassociation frame."""
    timestamp: datetime
    source_mac: str
    dest_mac: str
    bssid: str
    reason_code: int
    packet_number: int
    signal_strength: Optional[int] = None


@dataclass
class ClientDeauthReport:
    """Report of deauth/disassoc events for a specific client."""
    client_mac: str
    bssid: str
    deauth_count: int = 0
    disassoc_count: int = 0
    first_event: Optional[datetime] = None
    last_event: Optional[datetime] = None
    deauth_events: List[DeauthEvent] = field(default_factory=list)
    disassoc_events: List[DisassocEvent] = field(default_factory=list)
    suspicious: bool = False
    burst_threshold: int = 10  # Events per second to consider suspicious

    def add_deauth(self, event: DeauthEvent) -> None:
        self.deauth_count += 1
        self.deauth_events.append(event)
        if self.first_event is None or event.timestamp < self.first_event:
            self.first_event = event.timestamp
        if self.last_event is None or event.timestamp > self.last_event:
            self.last_event = event.timestamp
        self._check_suspicious()

    def add_disassoc(self, event: DisassocEvent) -> None:
        self.disassoc_count += 1
        self.disassoc_events.append(event)
        if self.first_event is None or event.timestamp < self.first_event:
            self.first_event = event.timestamp
        if self.last_event is None or event.timestamp > self.last_event:
            self.last_event = event.timestamp
        self._check_suspicious()

    def _check_suspicious(self) -> None:
        """Check for suspicious burst patterns."""
        total_events = self.deauth_count + self.disassoc_count
        if total_events >= self.burst_threshold and self.first_event and self.last_event:
            duration = (self.last_event - self.first_event).total_seconds()
            if duration > 0 and (total_events / duration) > 5:  # > 5 events/second
                self.suspicious = True


class PacketAnalyzer:
    """Analyzes packet captures for deauthentication/disassociation frames."""

    def __init__(self):
        self.deauth_events: List[DeauthEvent] = []
        self.disassoc_events: List[DisassocEvent] = []
        self.client_reports: Dict[str, ClientDeauthReport] = {}
        self.bssid_reports: Dict[str, Dict] = defaultdict(lambda: {
            'deauth_count': 0,
            'disassoc_count': 0,
            'clients_affected': set(),
        })

    def analyze_pcap(self, pcap_path: Path) -> Dict:
        """Analyze a pcap file for deauth/disassoc frames."""
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy not available, cannot analyze packets")
            return self._empty_result()

        if not pcap_path.exists():
            logger.error(f"PCAP file not found: {pcap_path}")
            return self._empty_result()

        self.deauth_events.clear()
        self.disassoc_events.clear()
        self.client_reports.clear()
        self.bssid_reports.clear()

        try:
            packets = rdpcap(str(pcap_path))
        except Exception as e:
            logger.error(f"Failed to read pcap: {e}")
            return self._empty_result()

        for i, packet in enumerate(packets):
            self._analyze_packet(packet, i)

        return self._generate_summary()

    def _analyze_packet(self, packet, packet_num: int) -> None:
        """Analyze a single packet for deauth/disassoc frames."""
        if not packet.haslayer(Dot11):
            return

        dot11 = packet[Dot11]
        
        # Check for deauthentication frame (type=0, subtype=12)
        if packet.haslayer(Dot11Deauth):
            deauth = packet[Dot11Deauth]
            event = DeauthEvent(
                timestamp=datetime.fromtimestamp(float(packet.time)),
                source_mac=dot11.addr2.upper() if dot11.addr2 else "Unknown",
                dest_mac=dot11.addr1.upper() if dot11.addr1 else "Unknown",
                bssid=dot11.addr3.upper() if dot11.addr3 else "Unknown",
                reason_code=deauth.reason if hasattr(deauth, 'reason') else 0,
                packet_number=packet_num,
                signal_strength=self._get_signal_strength(packet),
            )
            self.deauth_events.append(event)
            self._update_reports(event)

        # Check for disassociation frame (type=0, subtype=10)
        elif packet.haslayer(Dot11Disas):
            disas = packet[Dot11Disas]
            event = DisassocEvent(
                timestamp=datetime.fromtimestamp(float(packet.time)),
                source_mac=dot11.addr2.upper() if dot11.addr2 else "Unknown",
                dest_mac=dot11.addr1.upper() if dot11.addr1 else "Unknown",
                bssid=dot11.addr3.upper() if dot11.addr3 else "Unknown",
                reason_code=dasas.reason if hasattr(disas, 'reason') else 0,
                packet_number=packet_num,
                signal_strength=self._get_signal_strength(packet),
            )
            self.disassoc_events.append(event)
            self._update_reports(event)

    def _get_signal_strength(self, packet) -> Optional[int]:
        """Extract signal strength from RadioTap header."""
        if packet.haslayer(RadioTap):
            radiotap = packet[RadioTap]
            # Try to get dBm signal
            if hasattr(radiotap, 'dBm_AntSignal'):
                return radiotap.dBm_AntSignal
        return None

    def _update_reports(self, event) -> None:
        """Update client and BSSID reports with new event."""
        # Update client report (by destination MAC for deauth to client, source for deauth from client)
        client_mac = event.dest_mac
        if client_mac not in self.client_reports:
            self.client_reports[client_mac] = ClientDeauthReport(
                client_mac=client_mac,
                bssid=event.bssid,
            )
        
        if isinstance(event, DeauthEvent):
            self.client_reports[client_mac].add_deauth(event)
        else:
            self.client_reports[client_mac].add_disassoc(event)

        # Update BSSID report
        bssid_report = self.bssid_reports[event.bssid]
        bssid_report['clients_affected'].add(client_mac)
        if isinstance(event, DeauthEvent):
            bssid_report['deauth_count'] += 1
        else:
            bssid_report['disassoc_count'] += 1

    def _generate_summary(self) -> Dict:
        """Generate analysis summary."""
        return {
            'total_deauth': len(self.deauth_events),
            'total_disassoc': len(self.disassoc_events),
            'unique_clients': len(self.client_reports),
            'unique_bssids': len(self.bssid_reports),
            'suspicious_clients': sum(1 for r in self.client_reports.values() if r.suspicious),
            'client_reports': self.client_reports,
            'bssid_reports': dict(self.bssid_reports),
            'deauth_events': self.deauth_events,
            'disassoc_events': self.disassoc_events,
        }

    def _empty_result(self) -> Dict:
        return {
            'total_deauth': 0,
            'total_disassoc': 0,
            'unique_clients': 0,
            'unique_bssids': 0,
            'suspicious_clients': 0,
            'client_reports': {},
            'bssid_reports': {},
            'deauth_events': [],
            'disassoc_events': [],
        }

    def get_client_report(self, client_mac: str) -> Optional[ClientDeauthReport]:
        """Get report for a specific client."""
        return self.client_reports.get(client_mac.upper())

    def get_suspicious_clients(self) -> List[ClientDeauthReport]:
        """Get all clients with suspicious activity."""
        return [r for r in self.client_reports.values() if r.suspicious]

    def get_bssid_summary(self, bssid: str) -> Dict:
        """Get summary for a specific BSSID."""
        return self.bssid_reports.get(bssid.upper(), {})

    def live_analyze(self, interface: str, bssid: Optional[str] = None, 
                     channel: Optional[int] = None, duration: int = 60,
                     callback: Optional[Callable] = None) -> Dict:
        """Live analysis of deauth/disassoc frames (requires monitor mode)."""
        if not SCAPY_AVAILABLE:
            logger.warning("Scapy not available for live analysis")
            return self._empty_result()

        def packet_handler(pkt):
            self._analyze_packet(pkt, len(self.deauth_events) + len(self.disassoc_events))
            if callback:
                callback(self._generate_summary())

        # Build filter
        filter_str = "type mgt subtype deauth or type mgt subtype disassoc"
        if bssid:
            filter_str += f" and wlan addr3 {bssid}"

        try:
            sniff(
                iface=interface,
                filter=filter_str,
                prn=packet_handler,
                timeout=duration,
                store=0
            )
        except Exception as e:
            logger.error(f"Live analysis error: {e}")

        return self._generate_summary()


# For type hint
from typing import Callable