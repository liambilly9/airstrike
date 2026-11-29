"""Client discovery and monitoring using airodump-ng."""

import time
from pathlib import Path
from typing import List, Optional, Callable, Dict
from dataclasses import dataclass
import threading
import logging

from airstrike.parsers.airodump_parser import Client, Network, AirodumpLiveParser
from airstrike.core.process_manager import ProcessManager, ManagedProcess
from airstrike.core.network_scanner import NetworkScanner, ScanSession


logger = logging.getLogger(__name__)


@dataclass
class ClientScanSession:
    """Active client scan session for a specific network."""
    network: Network
    interface: str
    csv_prefix: str
    csv_path: Path
    process: ManagedProcess
    start_time: float
    parser: AirodumpLiveParser = None
    clients: Dict[str, Client] = None

    def __post_init__(self):
        if self.clients is None:
            self.clients = {}
        if self.parser is None:
            self.parser = AirodumpLiveParser()
            self.parser.set_output_file(self.csv_path)


class ClientScanner:
    """Manages client discovery for a specific network."""

    def __init__(self, process_manager: ProcessManager, network_scanner: NetworkScanner):
        self.process_manager = process_manager
        self.network_scanner = network_scanner
        self._current_session: Optional[ClientScanSession] = None
        self._update_callback: Optional[Callable[[List[Client]], None]] = None
        self._lock = threading.Lock()

    def start_client_scan(
        self,
        network: Network,
        interface: str,
        update_callback: Optional[Callable[[List[Client]], None]] = None,
        output_dir: Optional[Path] = None,
    ) -> ClientScanSession:
        """Start client discovery for a specific network (BSSID/channel)."""
        with self._lock:
            if self._current_session and self.process_manager.is_running(f"clients_{network.bssid.replace(':', '')}"):
                raise RuntimeError("Client scan already in progress")

            # Create output directory
            if output_dir is None:
                import tempfile
                output_dir = Path(tempfile.gettempdir()) / "airstrike_clients"
            output_dir.mkdir(parents=True, exist_ok=True)

            csv_prefix = str(output_dir / f"clients_{network.bssid.replace(':', '')}_{int(time.time())}")
            csv_path = Path(f"{csv_prefix}-01.csv")

            # Build airodump-ng command locked to network's channel and BSSID
            args = [
                "airodump-ng",
                "--bssid", network.bssid,
                "--channel", str(network.channel),
                "--manufacturer",
                "--write", csv_prefix,
                "--write-interval", "2",
                "--output-format", "csv",
                interface
            ]

            # Create live parser
            live_parser = AirodumpLiveParser()
            live_parser.set_output_file(csv_path)

            self._update_callback = update_callback

            # Start process
            managed = self.process_manager.start_process(
                name=f"clients_{network.bssid.replace(':', '')}",
                args=args,
                stdout_callback=self._on_stdout,
                stderr_callback=self._on_stderr,
            )

            session = ClientScanSession(
                network=network,
                interface=interface,
                csv_prefix=csv_prefix,
                csv_path=csv_path,
                process=managed,
                start_time=time.time(),
                parser=live_parser,
            )

            self._current_session = session
            logger.info(f"Started client scan for {network.essid} ({network.bssid}) on channel {network.channel}")

            return session

    def _on_stdout(self, line: str) -> None:
        pass

    def _on_stderr(self, line: str) -> None:
        pass

    def refresh(self) -> List[Client]:
        """Refresh client data from CSV."""
        with self._lock:
            if not self._current_session:
                return []
            
            # Use the session's live parser to read the client CSV
            networks, clients = self._current_session.parser.refresh()
            
            # Filter clients for this BSSID
            network_clients = [c for c in clients if c.bssid.upper() == self._current_session.network.bssid.upper()]
            
            # Update session client cache
            self._current_session.clients = {c.station_mac: c for c in network_clients}
            
            if self._update_callback:
                try:
                    self._update_callback(network_clients)
                except Exception as e:
                    logger.warning(f"Client update callback error: {e}")
            
            return network_clients

    def get_clients(self) -> List[Client]:
        """Get current clients for the target network."""
        with self._lock:
            if not self._current_session:
                return []
            return list(self._current_session.clients.values())

    def stop_client_scan(self) -> bool:
        """Stop the current client scan."""
        with self._lock:
            if not self._current_session:
                return False

            success = self.process_manager.terminate_process(
                f"clients_{self._current_session.network.bssid.replace(':', '')}"
            )
            
            if success:
                self.process_manager.cleanup_process(
                    f"clients_{self._current_session.network.bssid.replace(':', '')}"
                )
                logger.info(f"Stopped client scan for {self._current_session.network.bssid}")
            
            self._current_session = None
            self._update_callback = None
            return success

    def get_session(self) -> Optional[ClientScanSession]:
        """Get current client scan session."""
        return self._current_session

    def is_scanning(self) -> bool:
        """Check if a client scan is in progress."""
        with self._lock:
            if not self._current_session:
                return False
            return self.process_manager.is_running(
                f"clients_{self._current_session.network.bssid.replace(':', '')}"
            )

    def enrich_client_info(self, clients: List[Client]) -> List[Client]:
        """Enrich client info with IP/hostname from ARP/DHCP if available."""
        # This would integrate with system ARP table, DHCP leases, etc.
        # For now, return as-is with placeholders
        for client in clients:
            if not client.ip_address:
                client.ip_address = "Unknown (passive scan)"
            if not client.hostname:
                client.hostname = "Unknown (passive scan)"
        return clients