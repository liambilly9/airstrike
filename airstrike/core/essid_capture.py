"""Passive management-frame capture for hidden ESSID discovery.

The capture session is only created after the user explicitly requests ESSID
reveal.  It is strictly passive: Scapy's AsyncSniffer reads frames from the
existing monitor-mode interface and never injects anything.

No airodump-ng process is started here.  The existing channel-hopping scanner
and BSSID-locked client scanner keep their own CSV workflow untouched.
"""

from __future__ import annotations

import logging
import threading
from typing import Callable, Optional, Tuple

from airstrike.core.essid_reveal import SCAPY_AVAILABLE


logger = logging.getLogger(__name__)


def check_capture_capability(interface: str, monitor_manager=None) -> Tuple[bool, str]:
    """Verify that passive frame capture can run on the given interface.

    Requirements:
      - Scapy must be importable (declared project dependency).
      - The interface must exist and be in monitor mode.
    """
    if not SCAPY_AVAILABLE:
        return (
            False,
            "Scapy is not available. Passive frame capture requires the Python "
            "'scapy' package (already declared by AirStrike).",
        )

    if not interface:
        return False, "No monitor-mode interface is available."

    if monitor_manager is not None:
        try:
            if not monitor_manager.verify_monitor_mode(interface):
                return (
                    False,
                    f"Interface {interface} is not in monitor mode; passive "
                    "management-frame capture is unavailable.",
                )
        except Exception as exc:
            logger.warning("Monitor-mode verification failed: %s", exc)
            return False, f"Could not verify monitor mode on {interface}: {exc}"

    return True, f"Passive capture available on {interface}"


class EssidCaptureSession:
    """One passive Scapy capture session, reusable across observation windows."""

    def __init__(
        self,
        interface: str,
        engine: EssidEvidenceEngine,
        sniffer_factory: Optional[Callable] = None,
    ):
        self.interface = interface
        self.engine = engine
        self._sniffer_factory = sniffer_factory
        self._sniffer = None
        self._running = False
        self._lock = threading.RLock()
        self.packets_seen = 0
        self.packets_analyzed = 0
        self.capture_errors = 0

    # ------------------------------------------------------------ start
    def _default_factory(self, use_filter: bool):
        from scapy.all import AsyncSniffer

        kwargs = {
            "iface": self.interface,
            "prn": self.handle_packet,
            "store": False,
        }
        if use_filter:
            # Management frames only: beacons, probe requests/responses,
            # association and reassociation requests.
            kwargs["filter"] = "type mgt"
        return AsyncSniffer(**kwargs)

    def start(self) -> Tuple[bool, str]:
        """Start the passive sniffer.  Returns (ok, message)."""
        with self._lock:
            if self._running:
                return True, "Passive capture already running"

            try:
                if self._sniffer_factory is not None:
                    self._sniffer = self._sniffer_factory(
                        interface=self.interface,
                        engine=self.engine,
                        handler=self.handle_packet,
                    )
                else:
                    try:
                        self._sniffer = self._default_factory(use_filter=True)
                    except Exception:
                        # Some kernels/libpcap builds refuse the BPF filter;
                        # capturing everything is acceptable for a short,
                        # explicitly requested observation window.
                        self._sniffer = self._default_factory(use_filter=False)

                self._sniffer.start()
                self._running = True
                logger.info("Passive ESSID capture started on %s", self.interface)
                return True, f"Passive capture started on {self.interface}"
            except Exception as exc:
                self._sniffer = None
                self._running = False
                logger.error("Passive ESSID capture failed: %s", exc)
                return False, f"Failed to start passive capture: {exc}"

    def stop(self) -> None:
        """Stop the passive sniffer and release its socket."""
        with self._lock:
            sniffer = self._sniffer
            self._sniffer = None
            self._running = False

        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception as exc:
                logger.warning("Error stopping passive ESSID capture: %s", exc)
            else:
                logger.info("Passive ESSID capture stopped")

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    # ----------------------------------------------------------- intake
    def handle_packet(self, packet) -> None:
        """Sniffer callback.  Never raises into the capture thread."""
        with self._lock:
            self.packets_seen += 1
        try:
            finding = self.engine.process_packet(packet)
            if finding is not None:
                with self._lock:
                    self.packets_analyzed += 1
        except Exception as exc:  # pragma: no cover - defensive
            with self._lock:
                self.capture_errors += 1
            logger.debug("Error analyzing captured frame: %s", exc)
