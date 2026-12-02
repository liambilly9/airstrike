"""Client classification and state tracking for AP monitoring sessions.

Classifies every client of the selected AP according to the active
monitoring mode, tracks newly detected clients, and keeps clients that
disappear from the observation visible as OFFLINE (preserving their
classification) until they reappear or the session ends.

MAC classifications are held in memory for the current operation only and
are never persisted between sessions.
"""

import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from airstrike.parsers.airodump_parser import Client
from airstrike.core.monitor_command import MODE_ALL, MODE_PROTECT, MODE_DEAUTH


# Client statuses
STATUS_PROTECTED = "PROTECTED"
STATUS_UNAPPROVED = "UNAPPROVED"
STATUS_TARGET = "TARGET"
STATUS_APPROVED = "APPROVED"
STATUS_OFFLINE = "OFFLINE"

# Human-readable mode labels
MODE_LABELS = {
    MODE_ALL: "ALL CLIENTS",
    MODE_PROTECT: "PROTECT",
    MODE_DEAUTH: "TARGET (DEAUTH)",
}

# Map classification -> counter key
_CLASSIFICATION_KEYS = {
    STATUS_PROTECTED: "protected",
    STATUS_UNAPPROVED: "unapproved",
    STATUS_TARGET: "targets",
    STATUS_APPROVED: "approved",
}


@dataclass
class MonitoredClient:
    """A client tracked during a monitoring session."""

    client: Client
    classification: str  # active-mode classification (preserved while offline)
    status: str  # displayed status (classification or OFFLINE)
    is_new: bool = False  # True during the update cycle in which it first appeared
    first_detected: float = 0.0


class ClientMonitor:
    """Tracks and classifies clients of one AP during a monitoring session.

    Classification rules:
      - protect mode: listed MACs are PROTECTED, all others UNAPPROVED
      - deauth mode:  listed MACs are TARGET, all others APPROVED
      - all mode:     every client is UNAPPROVED

    Clients that vanish from the observation are never removed: they are
    marked OFFLINE while keeping their previous classification, and their
    active status is restored when they reappear.

    The first call to :meth:`update` establishes the baseline; clients first
    appearing in later updates are counted as newly detected.
    """

    def __init__(self, mode: str, macs: Optional[List[str]] = None):
        if mode not in (MODE_ALL, MODE_PROTECT, MODE_DEAUTH):
            raise ValueError(f"Unknown monitoring mode: '{mode}'")
        self.mode = mode
        # Normalized uppercase MACs, in memory only
        self.macs = {m.upper() for m in (macs or [])}
        self._entries: Dict[str, MonitoredClient] = {}
        self._baseline_done = False
        self._new_count = 0

    def _classify(self, mac: str) -> str:
        """Classify a MAC address according to the active mode."""
        if self.mode == MODE_PROTECT:
            return STATUS_PROTECTED if mac in self.macs else STATUS_UNAPPROVED
        if self.mode == MODE_DEAUTH:
            return STATUS_TARGET if mac in self.macs else STATUS_APPROVED
        return STATUS_UNAPPROVED

    def update(self, clients: List[Client], now: Optional[float] = None) -> List[MonitoredClient]:
        """Fold a fresh discovery snapshot into the tracked state.

        Returns the full list of tracked clients (active and offline) in
        first-seen order.
        """
        if now is None:
            now = time.time()

        # New-detection flag only lives for the update cycle it was raised in
        for entry in self._entries.values():
            entry.is_new = False

        seen = set()
        for client in clients:
            mac = (client.station_mac or "").upper()
            if not mac:
                continue
            seen.add(mac)

            entry = self._entries.get(mac)
            if entry is None:
                classification = self._classify(mac)
                is_new = self._baseline_done
                if is_new:
                    self._new_count += 1
                entry = MonitoredClient(
                    client=client,
                    classification=classification,
                    status=classification,
                    is_new=is_new,
                    first_detected=now,
                )
                self._entries[mac] = entry
            else:
                # Returning client: refresh data and restore active status
                entry.client = client
                entry.classification = self._classify(mac)
                entry.status = entry.classification

        # Disappearing clients stay visible, marked OFFLINE, classification kept
        for mac, entry in self._entries.items():
            if mac not in seen and entry.status != STATUS_OFFLINE:
                entry.status = STATUS_OFFLINE

        self._baseline_done = True
        return list(self._entries.values())

    def get_entries(self) -> List[MonitoredClient]:
        """Get all tracked clients in first-seen order."""
        return list(self._entries.values())

    def counters(self) -> Dict[str, int]:
        """Counters for the monitoring display.

        ``total``/``new``/``offline`` always present; classification counters
        reflect the active mode (protected/unapproved or targets/approved).
        Offline clients keep their classification and are still counted in it.
        """
        result = {
            "total": len(self._entries),
            "new": self._new_count,
            "offline": 0,
            "protected": 0,
            "unapproved": 0,
            "targets": 0,
            "approved": 0,
        }
        for entry in self._entries.values():
            if entry.status == STATUS_OFFLINE:
                result["offline"] += 1
            key = _CLASSIFICATION_KEYS.get(entry.classification)
            if key:
                result[key] += 1
        return result

    def get_target_macs(self) -> List[str]:
        """MACs currently classified as TARGET (deauth mode only)."""
        return [
            mac for mac, entry in self._entries.items()
            if entry.classification == STATUS_TARGET
        ]
