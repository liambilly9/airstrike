"""OUI (manufacturer) lookup from locally installed IEEE databases.

MAC normalization logic adapted from Wireshark's ouilookup.lua
(GPL-2.0+, (C) 2023-2025 Christopher Maynard): strip separators,
case-insensitive, use the first 3 octets (24-bit OUI).

Data sources (first available wins):
  - /usr/share/wireshark/manuf           (Wireshark, includes short names)
  - /usr/share/ieee-data/oui.csv         (Debian ieee-data package, CSV)
  - /usr/share/ieee-data/oui.txt         (IEEE registry text export)
  - /usr/share/aircrack-ng/airodump-ng-oui.txt (aircrack-ng)

No network access is performed: lookup is fully offline.
"""

import csv
import os
import re
import threading
from typing import Dict, List, Optional, Tuple

# Candidate data files, in preference order.
DATA_SOURCES: List[str] = [
    "/usr/share/wireshark/manuf",
    "/usr/share/ieee-data/oui.csv",
    "/usr/share/ieee-data/oui.txt",
    "/usr/share/aircrack-ng/airodump-ng-oui.txt",
]

# Legal-suffix stripper used to derive short display names.
_SHORTEN_SUFFIXES = [
    r"\s+Co\.?,?\s*Ltd\.?$",
    r"\s+Inc\.?$",
    r"\s+LLC\.?$",
    r"\s+Ltd\.?$",
    r"\s+Limited$",
    r"\s+Corporation$",
    r"\s+Corp\.?$",
    r"\s+GmbH$",
    r"\s+S\.?A\.?$",
    r"\s+PLC$",
    r"\s+AG$",
    r"\s+AB$",
    r"\s+Technologies\s+Co\.?,?\s*Ltd\.?$",
    r"\s+Technology\s+Co\.?,?\s*Ltd\.?$",
]

_MAX_SHORT_LEN = 22


def shorten_name(name: str, max_len: int = _MAX_SHORT_LEN) -> str:
    """Shorten a full IEEE organization name for table display.

    'TCL King Electrical Appliances(Huizhou)Co.,Ltd' -> 'TCL King Electrical…'
    'Apple, Inc.'                                    -> 'Apple'
    """
    if not name:
        return ""
    out = re.sub(r"\s+", " ", name).strip().strip(",")
    for suffix in _SHORTEN_SUFFIXES:
        out = re.sub(suffix, "", out, flags=re.IGNORECASE).strip().rstrip(",")
    # Truncate with ellipsis if still too long.
    if len(out) > max_len:
        out = out[: max_len - 1].rstrip() + "…"
    return out or re.sub(r"\s+", " ", name).strip()


def is_randomized_mac(mac: str) -> bool:
    """True if the MAC is locally administered (privacy-randomized).

    Checks the second-least-significant bit of the first octet (U/L bit).
    Randomized MACs have no vendor, so OUI lookup is meaningless for them.
    """
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(cleaned) < 2:
        return False
    try:
        return bool(int(cleaned[:2], 16) & 0x02)
    except ValueError:
        return False


class OUILookup:
    """Offline OUI -> manufacturer lookup with a cached in-memory database."""

    def __init__(self, sources: Optional[List[str]] = None):
        # Optional injection point for tests / alternate data files.
        self._sources = sources if sources is not None else DATA_SOURCES
        self._db: Dict[str, Tuple[str, str]] = {}  # oui -> (short, full)
        self._source_used: Optional[str] = None
        self._loaded = False
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ load
    def _parse_manuf(self, path: str) -> None:
        """Wireshark manuf format: 'XX:XX:XX\\tshort\\tlong' per line."""
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("#") or "\t" not in line:
                    continue
                parts = line.rstrip("\n").split("\t")
                prefix = parts[0].strip()
                m = re.fullmatch(r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}", prefix)
                if not m:
                    continue
                key = prefix.replace(":", "").upper()
                short = parts[1].strip() if len(parts) > 1 else ""
                full = parts[2].strip() if len(parts) > 2 else short
                if key and key not in self._db:
                    self._db[key] = (short or shorten_name(full), full)

    def _parse_oui_csv(self, path: str) -> None:
        """Debian ieee-data CSV: 'Registry,Assignment,Organization Name,Address'."""
        with open(path, newline="", encoding="utf-8", errors="ignore") as f:
            for row in csv.DictReader(f):
                key = (row.get("Assignment") or "").strip().upper()
                org = (row.get("Organization Name") or "").strip()
                if re.fullmatch(r"[0-9A-F]{6}", key) and key not in self._db:
                    self._db[key] = (shorten_name(org), org)

    def _parse_oui_txt(self, path: str) -> None:
        """IEEE text export: '38E2CA     (base 16)\\t\\tOrganization'."""
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.match(r"^\s*([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$", line)
                if m:
                    key = m.group(1).upper()
                    org = m.group(2).strip()
                    if key not in self._db:
                        self._db[key] = (shorten_name(org), org)

    def _load(self) -> None:
        with self._lock:
            if self._loaded:
                return
            parsers = [
                ("manuf", self._parse_manuf),
                ("csv", self._parse_oui_csv),
                ("txt", self._parse_oui_txt),
            ]
            for path in self._sources:
                if not os.path.isfile(path):
                    continue
                for tag, parser in parsers:
                    if path.endswith(tag):
                        try:
                            parser(path)
                        except Exception:
                            continue
                        break
                if self._db:
                    self._source_used = path
                    break
            self._loaded = True

    # ---------------------------------------------------------------- lookup
    def lookup(self, mac: str) -> Tuple[str, str, bool]:
        """Look up a MAC address.

        Returns (short_name, full_name, is_randomized).
          - Randomized MAC: ("Randomized", "", True)
          - Unresolved universal MAC: ("", "", False)
        """
        self._load()
        cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
        if len(cleaned) < 6:
            return "", "", False
        if is_randomized_mac(cleaned):
            return "Randomized", "", True
        short, full = self._db.get(cleaned[:6], ("", ""))
        return short, full, False

    def lookup_short(self, mac: str) -> str:
        """Convenience: short vendor name ('' when unknown)."""
        return self.lookup(mac)[0]

    @property
    def source_used(self) -> Optional[str]:
        """Path of the data file actually loaded (for diagnostics)."""
        self._load()
        return self._source_used

    @property
    def db_size(self) -> int:
        self._load()
        return len(self._db)


# Module-level singleton shared by parser and UI.
_singleton: Optional[OUILookup] = None
_singleton_lock = threading.Lock()


def get_oui_lookup() -> OUILookup:
    global _singleton
    with _singleton_lock:
        if _singleton is None:
            _singleton = OUILookup()
        return _singleton


def reset_cache() -> None:
    """Reset the module singleton (used by tests)."""
    global _singleton
    with _singleton_lock:
        _singleton = None


def lookup_vendor(mac: str) -> str:
    """Module-level convenience: short vendor name for a MAC ('' if unknown)."""
    return get_oui_lookup().lookup_short(mac)
