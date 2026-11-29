"""Packet capture management using airodump-ng and tcpdump."""

import time
import tempfile
from pathlib import Path
from typing import Optional, List, Callable
from dataclasses import dataclass
import logging

from airstrike.core.process_manager import ProcessManager, ManagedProcess


logger = logging.getLogger(__name__)


@dataclass
class CaptureSession:
    """Active packet capture session."""
    interface: str
    bssid: Optional[str]
    channel: Optional[int]
    output_path: Path
    process: ManagedProcess
    start_time: float
    packet_count: int = 0


class PacketCaptureManager:
    """Manages packet capture sessions."""

    def __init__(self, process_manager: ProcessManager):
        self.process_manager = process_manager
        self._current_session: Optional[CaptureSession] = None
        self._lock = __import__('threading').Lock()

    def start_capture(
        self,
        interface: str,
        output_dir: Optional[Path] = None,
        bssid: Optional[str] = None,
        channel: Optional[int] = None,
        cap_format: str = "pcap",
    ) -> CaptureSession:
        """Start packet capture."""
        with self._lock:
            if self._current_session and self.process_manager.is_running(f"capture_{self._current_session.interface}"):
                raise RuntimeError("Capture already in progress")

            if output_dir is None:
                output_dir = Path(tempfile.gettempdir()) / "airstrike_captures"
            output_dir.mkdir(parents=True, exist_ok=True)

            timestamp = int(time.time())
            suffix = f"_{bssid.replace(':', '')}" if bssid else ""
            output_name = f"capture_{interface}{suffix}_{timestamp}.{cap_format}"
            output_path = output_dir / output_name

            # Build airodump-ng command for capture
            args = ["airodump-ng"]
            
            if bssid:
                args.extend(["--bssid", bssid])
            if channel:
                args.extend(["--channel", str(channel)])
            
            args.extend([
                "--write", str(output_path.with_suffix('')),
                "--output-format", cap_format,
                interface
            ])

            managed = self.process_manager.start_process(
                name=f"capture_{interface}",
                args=args,
            )

            session = CaptureSession(
                interface=interface,
                bssid=bssid,
                channel=channel,
                output_path=output_path,
                process=managed,
                start_time=time.time(),
            )

            self._current_session = session
            logger.info(f"Started packet capture on {interface} to {output_path}")

            return session

    def stop_capture(self) -> Optional[Path]:
        """Stop packet capture and return output file path."""
        with self._lock:
            if not self._current_session:
                return None

            success = self.process_manager.terminate_process(
                f"capture_{self._current_session.interface}"
            )
            
            output_path = self._current_session.output_path
            
            if success:
                self.process_manager.cleanup_process(f"capture_{self._current_session.interface}")
                logger.info(f"Stopped packet capture, saved to {output_path}")
            
            self._current_session = None
            return output_path if success else None

    def get_session(self) -> Optional[CaptureSession]:
        """Get current capture session."""
        return self._current_session

    def is_capturing(self) -> bool:
        """Check if capture is in progress."""
        with self._lock:
            if not self._current_session:
                return False
            return self.process_manager.is_running(f"capture_{self._current_session.interface}")