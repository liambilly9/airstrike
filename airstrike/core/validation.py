"""Input validation utilities for AirStrike."""

import re
from typing import Optional


# MAC address regex: supports both colon and hyphen separators
_MAC_REGEX = re.compile(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$')


def validate_mac_address(mac: str) -> str:
    """
    Validate and normalize a MAC address.

    Args:
        mac: MAC address string (e.g., "AA:BB:CC:DD:EE:FF" or "aa-bb-cc-dd-ee-ff")

    Returns:
        Normalized MAC address in uppercase with colon separators (e.g., "AA:BB:CC:DD:EE:FF")

    Raises:
        ValueError: If the MAC address format is invalid
    """
    if not mac or not isinstance(mac, str):
        raise ValueError("MAC address must be a non-empty string")

    mac = mac.strip()

    if not _MAC_REGEX.match(mac):
        raise ValueError(
            f"Invalid MAC address format: '{mac}'. "
            f"Expected format: AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF"
        )

    # Normalize: uppercase, convert hyphens to colons
    normalized = mac.upper().replace('-', ':')

    return normalized


def is_valid_mac_address(mac: str) -> bool:
    """
    Check if a string is a valid MAC address without raising.

    Args:
        mac: MAC address string to validate

    Returns:
        True if valid, False otherwise
    """
    try:
        validate_mac_address(mac)
        return True
    except ValueError:
        return False


def normalize_mac_address(mac: str) -> Optional[str]:
    """
    Normalize a MAC address if valid, return None if invalid.

    Args:
        mac: MAC address string

    Returns:
        Normalized MAC address or None if invalid
    """
    try:
        return validate_mac_address(mac)
    except ValueError:
        return None