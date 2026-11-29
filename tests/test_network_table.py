"""Tests for the NetworkTable live display (Rich rendering)."""

import pytest
from datetime import datetime
from unittest.mock import MagicMock

from airstrike.ui.network_table import NetworkTable
from airstrike.parsers.airodump_parser import Network


class TestNetworkTable:
    """Test NetworkTable rendering and live view."""

    @pytest.fixture
    def console(self):
        from rich.console import Console
        return Console(record=True, width=120)

    @pytest.fixture
    def table(self, console):
        return NetworkTable(console=console)

    @pytest.fixture
    def sample_networks(self):
        now = datetime.now()
        return [
            Network(
                bssid="AA:BB:CC:DD:EE:FF",
                essid="TestNet",
                channel=6,
                power=-45,
                encryption="WPA2",
                auth="PSK",
                cipher="CCMP",
                first_seen=now,
                last_seen=now,
                stations_count=2,
                wps="1.0",
                manufacturer="Vendor",
                network_id=1,
            ),
            Network(
                bssid="11:22:33:44:55:66",
                essid="",
                channel=11,
                power=-70,
                encryption="WEP",
                auth="OPEN",
                cipher="WEP40",
                first_seen=now,
                last_seen=now,
                stations_count=0,
                wps="",
                manufacturer="",
                network_id=2,
            ),
        ]

    def test_render_once(self, table, sample_networks, console):
        """render_once should not crash and produce output."""
        table.update_networks(sample_networks)
        table.set_interface_info("wlan0mon", "monitor")
        table.render_once()

        output = console.export_text()
        assert "WIRELESS NETWORK DISCOVERY" in output
        assert "TestNet" in output
        assert "AA:BB:CC" in output  # truncated in capture, but prefix present
        assert "SCANNING" in output or "STOPPED" in output

    def test_live_view_renders(self, table, sample_networks, console):
        """The _LiveView renderable should be printable."""
        table.update_networks(sample_networks)
        table.set_interface_info("wlan0mon", "monitor")

        view = NetworkTable._LiveView(table)
        console.print(view)

        output = console.export_text()
        assert "WIRELESS NETWORK DISCOVERY" in output
        assert "TestNet" in output
        assert "AA:BB:CC" in output
        assert "Interface: wlan0mon" in output
        assert "Mode: monitor" in output

    def test_empty_table_renders(self, table, console):
        """Empty table renders placeholder row."""
        table.render_once()
        output = console.export_text()
        assert "—" in output or "STOPPED" in output

    def test_selection_prompt(self, table, console):
        """print_selection_prompt outputs without error."""
        table.print_selection_prompt()
        output = console.export_text()
        assert "Select network" in output

    def test_network_details(self, table, sample_networks, console):
        """print_network_details renders details panel."""
        table.print_network_details(sample_networks[0])
        output = console.export_text()
        assert "NETWORK DETAILS" in output
        assert "TestNet" in output
        assert "AA:BB:CC" in output
        assert "WPA2" in output
        assert "-45 dBm" in output


if __name__ == "__main__":
    pytest.main([__file__, "-v"])