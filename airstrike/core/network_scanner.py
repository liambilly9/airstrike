"""Network discovery using airodump-ng."""

import subprocess
import time
import tempfile
from pathlib import Path
from typing import List, Optional, Callable
from dataclasses import dataclass
import threading
import logging

from airstrike.parsers.airodump_parser import AirodumpLiveParser, Network, Client
from airstrike.core.process_manager import ProcessManager, ManagedProcess


logger = logging.getLogger(__name__)


@dataclass
class ScanSession:
    """Active network scan session."""
    interface: str
    csv_prefix: str
    csv_path: Path
    process: ManagedProcess
    parser: AirodumpLiveParser
    start_time: float
    channel_hop: bool = True
    channels: Optional[List[int]] = None
    persistent_output: bool = False


class NetworkScanner:
    """Manages wireless network discovery using airodump-ng."""

    def __init__(self, process_manager: ProcessManager):
        self.process_manager = process_manager
        self.parser = AirodumpLiveParser()
        self._current_session: Optional[ScanSession] = None
        self._update_callback: Optional[Callable[[List[Network], List[Client]], None]] = None
        self._lock = threading.Lock()

    def start_scan(
        self,
        interface: str,
        channel_hop: bool = True,
        channels: Optional[List[int]] = None,
        update_callback: Optional[Callable[[List[Network], List[Client]], None]] = None,
        output_dir: Optional[Path] = None,
        write_output: Optional[Path] = None,
    ) -> ScanSession:
        """Start network discovery scan.

        Args:
            interface: Wireless interface in monitor mode
            channel_hop: Whether to hop channels (default: True)
            channels: Specific channels to scan (overrides channel_hop)
            update_callback: Callback for live updates
            output_dir: Directory for temporary CSV files (default: /tmp/airstrike_scans)
            write_output: If specified, write persistent CSV to this path.
                          If None, uses a temporary file that is cleaned up on stop.
        """
        with self._lock:
            if self._current_session and self.process_manager.is_running(f"scan_{self._current_session.interface}"):
                raise RuntimeError("Scan already in progress")

            # Create output directory for temp files
            if output_dir is None:
                output_dir = Path(tempfile.gettempdir()) / "airstrike_scans"
            output_dir.mkdir(parents=True, exist_ok=True)

            # Determine CSV prefix
            if write_output:
                # User wants persistent output - use their path as prefix
                csv_prefix = str(write_output.with_suffix(''))  # Remove extension if any
                csv_path = write_output
                persistent_output = True
            else:
                # No persistent output requested - use temp file
                csv_prefix = str(output_dir / f"scan_{interface}_{int(time.time())}")
                csv_path = Path(f"{csv_prefix}-01.csv")
                persistent_output = False

            # Build airodump-ng command
            args = ["airodump-ng"]
            
            if channel_hop:
                args.extend(["--channel", "1-13"])
            elif channels:
                args.extend(["--channel", ",".join(map(str, channels))])
            
            # Include manufacturer lookup (OUI)
            args.append("--manufacturer")
            
            if write_output or True:  # Always write CSV for parsing; temp file if not persistent
                args.extend([
                    "--write", csv_prefix,
                    "--write-interval", "2",
                    "--output-format", "csv",
                    interface
                ])

            self._update_callback = update_callback

            # Start process
            managed = self.process_manager.start_process(
                name=f"scan_{interface}",
                args=args,
                stdout_callback=self._on_stdout,
                stderr_callback=self._on_stderr,
            )

            # Create parser and set output file
            self.parser = AirodumpLiveParser()
            self.parser.set_output_file(csv_path)

            session = ScanSession(
                interface=interface,
                csv_prefix=csv_prefix,
                csv_path=csv_path,
                process=managed,
                parser=self.parser,
                start_time=time.time(),
                channel_hop=channel_hop,
                channels=channels,
                persistent_output=persistent_output,
            )

            self._current_session = session
            logger.info(f"Started network scan on {interface}")

            return session

    def _on_stdout(self, line: str) -> None:
        """Handle stdout from airodump-ng."""
        # airodump-ng doesn't output much to stdout in CSV mode
        pass

    def _on_stderr(self, line: str) -> None:
        """Handle stderr from airodump-ng."""
        # airodump-ng outputs status to stderr
        pass

    def refresh(self) -> tuple[List[Network], List[Client]]:
        """Refresh scan data from CSV."""
        with self._lock:
            if not self._current_session:
                return [], []
            
            networks, clients = self._current_session.parser.refresh()
            
            if self._update_callback:
                try:
                    self._update_callback(networks, clients)
                except Exception as e:
                    logger.warning(f"Update callback error: {e}")
            
            return networks, clients

    def get_networks(self) -> List[Network]:
        """Get current networks."""
        return self.parser.get_networks()

    def get_clients(self) -> List[Client]:
        """Get current clients."""
        return self.parser.get_clients()

    def stop_scan(self) -> bool:
        """Stop the current network scan."""
        with self._lock:
            if not self._current_session:
                return False

            success = self.process_manager.terminate_process(
                f"scan_{self._current_session.interface}"
            )
            
            if success:
                self.process_manager.cleanup_process(f"scan_{self._current_session.interface}")
                logger.info(f"Stopped network scan on {self._current_session.interface}")
            
            self._current_session = None
            self._update_callback = None
            return success

    def get_session(self) -> Optional[ScanSession]:
        """Get current scan session."""
        return self._current_session

    def is_scanning(self) -> bool:
        """Check if a scan is in progress."""
        with self._lock:
            if not self._current_session:
                return False
            return self.process_manager.is_running(f"scan_{self._current_session.interface}")

    def cleanup_temp_files(self) -> None:
        """Clean up temporary CSV files."""
        if self._current_session:
            for suffix in ['-01.csv', '-01.kismet.csv', '-01.kismet.netxml', '-01.log.csv', '-01.cap']:
                path = Path(f"{self._current_session.csv_prefix}{suffix}")
                if path.exists():
                    try:
                        path.unlink()
                    except Exception:
                        pass