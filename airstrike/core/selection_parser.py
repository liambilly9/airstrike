"""Selection parser for network/client selection with optional packet counts."""

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple
from enum import Enum


class ParseError(Exception):
    """Selection parsing error."""
    pass


@dataclass
class SelectionItem:
    """A single selection item with ID and count."""
    index: int  # 1-based index from display
    count: int = 1

    def __post_init__(self):
        if self.count < 1:
            raise ValueError("Count must be >= 1")
        if self.index < 1:
            raise ValueError("Index must be >= 1")


@dataclass
class ShowCommand:
    """Parsed ESSID-reveal command.

    - ``-show`` -> network-wide passive ESSID discovery for the selected AP.
    - ``N-show`` -> network-wide passive ESSID discovery targeting network index N.
    """

    mode: str = "network"  # Only network-wide AP-centered mode supported
    network_index: Optional[int] = None
    raw_input: str = ""
    valid: bool = True
    error: str = ""


@dataclass
class SelectionResult:
    """Result of parsing a selection string."""
    items: List[SelectionItem]
    raw_input: str
    valid: bool = True
    error: str = ""

    def get_indices(self) -> List[int]:
        """Get list of selected indices (1-based)."""
        return [item.index for item in self.items]

    def get_counts(self) -> List[int]:
        """Get list of counts for each item."""
        return [item.count for item in self.items]

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self):
        return iter(self.items)


class SelectionParser:
    """Parses selection strings like '1,2,3' or '1[100],2[1000],3'."""

    # Pattern: number optionally followed by [number]
    ITEM_PATTERN = re.compile(r'^(\d+)(?:\[(\d+)\])?$')

    # Reasonable limits
    MAX_INDEX = 10000
    MAX_COUNT = 100000
    MAX_ITEMS = 1000

    def __init__(
        self,
        max_index: int = MAX_INDEX,
        max_count: int = MAX_COUNT,
        max_items: int = MAX_ITEMS,
    ):
        self.max_index = max_index
        self.max_count = max_count
        self.max_items = max_items

    def parse(self, input_str: str) -> SelectionResult:
        """Parse a selection string."""
        input_str = input_str.strip()
        
        if not input_str:
            return SelectionResult(
                items=[],
                raw_input=input_str,
                valid=False,
                error="Empty selection"
            )

        # Split by comma
        parts = [p.strip() for p in input_str.split(',')]
        
        if len(parts) > self.max_items:
            return SelectionResult(
                items=[],
                raw_input=input_str,
                valid=False,
                error=f"Too many selections (max {self.max_items})"
            )

        items = []
        seen_indices = set()

        for part in parts:
            if not part:
                continue

            match = self.ITEM_PATTERN.match(part)
            if not match:
                return SelectionResult(
                    items=[],
                    raw_input=input_str,
                    valid=False,
                    error=f"Invalid format: '{part}'. Use format like '1' or '1[100]'"
                )

            index = int(match.group(1))
            count = int(match.group(2)) if match.group(2) else 1

            # Validate index
            if index < 1:
                return SelectionResult(
                    items=[],
                    raw_input=input_str,
                    valid=False,
                    error=f"Index must be >= 1, got {index}"
                )
            if index > self.max_index:
                return SelectionResult(
                    items=[],
                    raw_input=input_str,
                    valid=False,
                    error=f"Index {index} exceeds maximum {self.max_index}"
                )

            # Validate count
            if count < 1:
                return SelectionResult(
                    items=[],
                    raw_input=input_str,
                    valid=False,
                    error=f"Count must be >= 1, got {count}"
                )
            if count > self.max_count:
                return SelectionResult(
                    items=[],
                    raw_input=input_str,
                    valid=False,
                    error=f"Count {count} exceeds maximum {self.max_count}"
                )

            # Check for duplicates
            if index in seen_indices:
                return SelectionResult(
                    items=[],
                    raw_input=input_str,
                    valid=False,
                    error=f"Duplicate index: {index}"
                )
            seen_indices.add(index)

            items.append(SelectionItem(index=index, count=count))

        if not items:
            return SelectionResult(
                items=[],
                raw_input=input_str,
                valid=False,
                error="No valid selections"
            )

        return SelectionResult(
            items=items,
            raw_input=input_str,
            valid=True,
        )

    def parse_network_selection(self, input_str: str, max_networks: int) -> SelectionResult:
        """Parse network selection with network count limit."""
        parser = SelectionParser(max_index=max_networks, max_items=1)
        result = parser.parse(input_str)
        if result.valid and len(result.items) > 1:
            return SelectionResult(
                items=[],
                raw_input=input_str,
                valid=False,
                error="Only one network can be selected at a time"
            )
        return result

    def parse_client_selection(self, input_str: str, max_clients: int) -> SelectionResult:
        """Parse client selection with client count limit."""
        return SelectionParser(max_index=max_clients).parse(input_str)

    @staticmethod
    def format_confirmation(result: SelectionResult, 
                           get_name: callable = None) -> str:
        """Format a confirmation summary for the selection."""
        if not result.valid:
            return f"Invalid selection: {result.error}"

        lines = ["Selection Summary:", "-" * 40]
        for item in result.items:
            name = get_name(item.index) if get_name else f"Item {item.index}"
            count_str = f" (count: {item.count})" if item.count > 1 else ""
            lines.append(f"  {item.index}. {name}{count_str}")
        lines.append("-" * 40)
        lines.append(f"Total: {len(result.items)} item(s)")
        return "\n".join(lines)


def parse_selection(input_str: str, max_index: int = 10000) -> SelectionResult:
    """Convenience function for quick parsing."""
    return SelectionParser(max_index=max_index).parse(input_str)


def parse_show_command(input_str: str, max_client_index: int = SelectionParser.MAX_INDEX) -> Optional[ShowCommand]:
    """Parse an ESSID-reveal command, or return None for non-show input.

    Supported forms:
      ``-show``       -> network-wide passive ESSID discovery for currently selected AP
      ``<ID>-show``   -> network-wide passive ESSID discovery targeting network ID <ID>
    """
    text = (input_str or "").strip()
    lowered = text.lower()

    if lowered == "-show":
        return ShowCommand(mode="network", network_index=None, raw_input=text, valid=True)

    match = re.match(r'^(\d+)-show$', lowered)
    if match:
        idx = int(match.group(1))
        if idx >= 1:
            return ShowCommand(mode="network", network_index=idx, raw_input=text, valid=True)

    if "show" in lowered:
        return ShowCommand(
            raw_input=text,
            valid=False,
            error=(
                "Invalid ESSID reveal syntax. Use '-show' or '<ID>-show' (e.g. '5-show') "
                "for AP-centered passive discovery."
            ),
        )

    return None