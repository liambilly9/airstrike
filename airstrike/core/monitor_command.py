"""Parser for AP client-monitoring commands entered at the network prompt.

Supported grammar (tokenized with ``shlex`` so quoted arguments work; the
shell/prompt handles quoting, no custom quote parser is implemented):

    <ID>                              ordinary AP selection (unchanged)
    <ID>[<COUNT>]                     all-clients monitoring mode
    <ID>[<COUNT>] --protect <MAC> ... protect mode
    <ID>[<COUNT>] --deauth <MAC> ...  target-selection mode

``--protect`` and ``--deauth`` are mutually exclusive. When a mode flag is
supplied without a bracketed count, the packet count defaults to ``1``.
Plain ``<ID>`` input returns ``None`` so existing selection handling is
untouched.
"""

import re
import shlex
from dataclasses import dataclass, field
from typing import List, Optional

from airstrike.core.validation import validate_mac_address
from airstrike.core.selection_parser import SelectionParser


# First token: network ID with optional bracketed packet count.
_HEAD_PATTERN = re.compile(r'^(\d+)(?:\[(\d*)\])?$')

# Mode flags
PROTECT_FLAG = "--protect"
DEAUTH_FLAG = "--deauth"

# Monitoring modes
MODE_ALL = "all"
MODE_PROTECT = "protect"
MODE_DEAUTH = "deauth"


@dataclass
class MonitorCommand:
    """Parsed AP client-monitoring command.

    - ``network_index``: 1-based network ID from the discovery table.
    - ``packet_count``: validated positive packet count (default 1).
    - ``mode``: "all" | "protect" | "deauth".
    - ``macs``: normalized (uppercase, colon-separated) MAC addresses,
      duplicates removed, order preserved. Held in memory only.
    """

    network_index: int
    packet_count: int = 1
    mode: str = MODE_ALL
    macs: List[str] = field(default_factory=list)
    raw_input: str = ""
    valid: bool = True
    error: str = ""

    @property
    def is_monitoring(self) -> bool:
        """Whether this command starts a monitoring session."""
        return self.mode in (MODE_ALL, MODE_PROTECT, MODE_DEAUTH)


def _invalid(raw_input: str, error: str) -> MonitorCommand:
    return MonitorCommand(
        network_index=0,
        raw_input=raw_input,
        valid=False,
        error=error,
    )


def parse_monitor_command(
    raw_input: str,
    max_count: int = SelectionParser.MAX_COUNT,
) -> Optional[MonitorCommand]:
    """Parse a network-prompt monitoring command.

    Returns ``None`` when the input is not monitoring syntax (plain ``<ID>``,
    ``-show`` forms, empty input, ...) so existing prompt handling proceeds
    unchanged. Returns a ``MonitorCommand`` (possibly ``valid=False``) when
    the input uses monitoring syntax — invalid input is never silently
    treated as ordinary selection.
    """
    text = (raw_input or "").strip()
    if not text:
        return None

    try:
        tokens = shlex.split(text)
    except ValueError:
        # Unbalanced quoting: if it references monitoring syntax, report it
        # as an invalid monitoring command; otherwise not our syntax.
        if PROTECT_FLAG in text or DEAUTH_FLAG in text or "[" in text:
            return _invalid(text, f"Malformed command (unbalanced quoting): '{text}'")
        return None

    if not tokens:
        return None

    head_match = _HEAD_PATTERN.match(tokens[0])
    if not head_match:
        # Flags without a leading network ID are monitoring syntax too.
        if PROTECT_FLAG in tokens or DEAUTH_FLAG in tokens:
            return _invalid(
                text,
                "Command must start with a network ID, e.g. '2 --protect AA:BB:CC:DD:EE:FF'",
            )
        # '<ID>[...]' is intended as monitoring syntax: report malformed
        # counts instead of falling back to ordinary selection.
        if re.match(r'^\d+\[', tokens[0]):
            return _invalid(
                text,
                f"Invalid packet-count syntax: '{tokens[0]}'. "
                f"Use a positive integer in brackets, e.g. '2[1000]'",
            )
        return None

    network_index = int(head_match.group(1))
    count_text = head_match.group(2)  # None (no bracket) | '' | digits
    has_bracket = count_text is not None

    if network_index < 1:
        return _invalid(text, f"Network ID must be >= 1, got {network_index}")

    # --protect and --deauth are mutually exclusive
    if PROTECT_FLAG in tokens and DEAUTH_FLAG in tokens:
        return _invalid(text, "--protect and --deauth are mutually exclusive")

    # Parse optional mode flags and MAC addresses
    mode: Optional[str] = None
    macs: List[str] = []

    for token in tokens[1:]:
        if token == PROTECT_FLAG:
            if mode is not None:
                return _invalid(
                    text,
                    f"{PROTECT_FLAG} cannot be repeated",
                )
            mode = MODE_PROTECT
        elif token == DEAUTH_FLAG:
            if mode is not None:
                return _invalid(
                    text,
                    f"{DEAUTH_FLAG} cannot be repeated",
                )
            mode = MODE_DEAUTH
        elif mode is None:
            return _invalid(
                text,
                f"Unexpected argument '{token}'. "
                f"Use {PROTECT_FLAG} or {DEAUTH_FLAG} followed by MAC addresses",
            )
        else:
            if not token:
                return _invalid(text, "Empty MAC address argument")
            try:
                macs.append(validate_mac_address(token))
            except ValueError as e:
                return _invalid(text, str(e))

    if mode is None and not has_bracket:
        # Plain '<ID>' -> ordinary selection, existing handling applies.
        return None

    # Packet count: bracketed value, or default 1 for flag-only commands
    if has_bracket:
        if count_text == "":
            return _invalid(text, "Empty packet count in brackets. Use a positive integer, e.g. '2[1000]'")
        packet_count = int(count_text)
        if packet_count < 1:
            return _invalid(text, f"Packet count must be a positive integer, got {packet_count}")
        if packet_count > max_count:
            return _invalid(text, f"Packet count {packet_count} exceeds maximum {max_count}")
    else:
        packet_count = 1

    # Resolve monitoring mode
    if mode is None:
        mode = MODE_ALL
    elif not macs:
        flag = PROTECT_FLAG if mode == MODE_PROTECT else DEAUTH_FLAG
        return _invalid(text, f"{flag} requires at least one MAC address")

    # Remove duplicate MACs, preserving order
    deduped: List[str] = []
    seen = set()
    for mac in macs:
        if mac not in seen:
            seen.add(mac)
            deduped.append(mac)

    return MonitorCommand(
        network_index=network_index,
        packet_count=packet_count,
        mode=mode,
        macs=deduped,
        raw_input=text,
        valid=True,
    )
