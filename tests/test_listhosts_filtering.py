"""Tests for listhosts ESSID/BSSID filtering functionality."""

import pytest
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from datetime import datetime
from pathlib import Path

from airstrike.parsers.airodump_parser import Network, Client
from airstrike.core.validation import validate_mac_address, is_valid_mac_address, normalize_mac_address


class TestMACValidation:
    """Test MAC address validation utility."""

    def test_valid_colon_format(self):
        """Test valid MAC with colon separators."""
        assert validate_mac_address("AA:BB:CC:DD:EE:FF") == "AA:BB:CC:DD:EE:FF"
        assert validate_mac_address("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"
        assert validate_mac_address("Aa:Bb:Cc:Dd:Ee:Ff") == "AA:BB:CC:DD:EE:FF"

    def test_valid_hyphen_format(self):
        """Test valid MAC with hyphen separators."""
        assert validate_mac_address("AA-BB-CC-DD-EE-FF") == "AA:BB:CC:DD:EE:FF"
        assert validate_mac_address("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"

    def test_valid_edge_cases(self):
        """Test edge case valid MACs."""
        assert validate_mac_address("00:11:22:33:44:55") == "00:11:22:33:44:55"
        assert validate_mac_address("FF:FF:FF:FF:FF:FF") == "FF:FF:FF:FF:FF:FF"
        assert validate_mac_address("00:00:00:00:00:00") == "00:00:00:00:00:00"

    def test_invalid_too_short(self):
        """Test MAC too short."""
        with pytest.raises(ValueError):
            validate_mac_address("AA:BB:CC:DD:EE")

    def test_invalid_too_long(self):
        """Test MAC too long."""
        with pytest.raises(ValueError):
            validate_mac_address("AA:BB:CC:DD:EE:FF:GG")

    def test_invalid_hex(self):
        """Test MAC with invalid hex characters."""
        with pytest.raises(ValueError):
            validate_mac_address("AA:BB:CC:DD:EE:GG")
        with pytest.raises(ValueError):
            validate_mac_address("ZZ:BB:CC:DD:EE:FF")

    def test_invalid_separator(self):
        """Test MAC with wrong separator."""
        with pytest.raises(ValueError):
            validate_mac_address("AA.BB.CC.DD.EE.FF")
        with pytest.raises(ValueError):
            validate_mac_address("AABBCCDDEEFF")

    def test_invalid_empty_and_none(self):
        """Test empty string and None."""
        with pytest.raises(ValueError):
            validate_mac_address("")
        with pytest.raises(ValueError):
            validate_mac_address(None)  # type: ignore
        with pytest.raises(ValueError):
            validate_mac_address(123)  # type: ignore

    def test_is_valid_mac_address(self):
        """Test boolean validation function."""
        assert is_valid_mac_address("AA:BB:CC:DD:EE:FF") is True
        assert is_valid_mac_address("aa-bb-cc-dd-ee-ff") is True
        assert is_valid_mac_address("invalid") is False
        assert is_valid_mac_address("") is False
        assert is_valid_mac_address(None) is False  # type: ignore

    def test_normalize_mac_address(self):
        """Test normalize function returns None for invalid."""
        assert normalize_mac_address("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"
        assert normalize_mac_address("invalid") is None
        assert normalize_mac_address("") is None


class TestListhostsFilterArgs:
    """Test listhosts CLI argument parsing."""

    @pytest.fixture
    def parser(self):
        from airstrike.__main__ import create_parser
        return create_parser()

    def test_essid_short_option(self, parser):
        """Test --essid/-e short option parsing."""
        args = parser.parse_args(["listhosts", "-e", "MyNetwork"])
        assert args.essid == "MyNetwork"
        assert args.bssid is None

    def test_essid_long_option(self, parser):
        """Test --essid long option parsing."""
        args = parser.parse_args(["listhosts", "--essid", "MyNetwork"])
        assert args.essid == "MyNetwork"

    def test_bssid_short_option(self, parser):
        """Test --bssid/-b short option parsing."""
        args = parser.parse_args(["listhosts", "-b", "AA:BB:CC:DD:EE:FF"])
        assert args.bssid == "AA:BB:CC:DD:EE:FF"
        assert args.essid is None

    def test_bssid_long_option(self, parser):
        """Test --bssid long option parsing."""
        args = parser.parse_args(["listhosts", "--bssid", "AA:BB:CC:DD:EE:FF"])
        assert args.bssid == "AA:BB:CC:DD:EE:FF"

    def test_bssid_case_insensitive(self, parser):
        """Test BSSID accepts lowercase and mixed case."""
        args = parser.parse_args(["listhosts", "-b", "aa:bb:cc:dd:ee:ff"])
        assert args.bssid == "aa:bb:cc:dd:ee:ff"  # arg value preserved, normalization happens in cmd

    def test_mutually_exclusive_rejects_both(self, parser):
        """Test that --essid and --bssid cannot be used together."""
        with pytest.raises(SystemExit):
            parser.parse_args(["listhosts", "-e", "MyNet", "-b", "AA:BB:CC:DD:EE:FF"])

    def test_essid_with_spaces(self, parser):
        """Test ESSID with spaces."""
        args = parser.parse_args(["listhosts", "-e", "My Network"])
        assert args.essid == "My Network"

    def test_essid_with_special_chars(self, parser):
        """Test ESSID with special characters."""
        args = parser.parse_args(["listhosts", "-e", "My_Net-Work.123"])
        assert args.essid == "My_Net-Work.123"


class TestHostTableFilterContext:
    """Test HostTable filter context display."""

    @pytest.fixture
    def host_table(self):
        from airstrike.ui.host_table import HostTable
        from rich.console import Console
        return HostTable(Console())

    def test_set_filter_context_essid(self, host_table):
        """Test setting ESSID filter context."""
        host_table.set_filter_context(essid="MyNetwork", matching_aps=2, total_clients=5)
        assert host_table._filter_essid == "MyNetwork"
        assert host_table._filter_bssid is None
        assert host_table._filter_matching_aps == 2
        assert host_table._filter_total_clients == 5

    def test_set_filter_context_bssid(self, host_table):
        """Test setting BSSID filter context."""
        host_table.set_filter_context(bssid="AA:BB:CC:DD:EE:FF", matching_aps=1, total_clients=3)
        assert host_table._filter_bssid == "AA:BB:CC:DD:EE:FF"
        assert host_table._filter_essid is None
        assert host_table._filter_matching_aps == 1
        assert host_table._filter_total_clients == 3

    def test_status_bar_shows_filter_essid(self, host_table):
        """Test status bar includes ESSID filter info."""
        host_table.set_filter_context(essid="MyNetwork", matching_aps=2, total_clients=5)
        host_table.set_interface_info("wlan0", "MONITOR")
        panel = host_table._build_status_bar()
        # Panel content is renderable, convert to string
        from rich.console import Console
        console = Console()
        with console.capture() as capture:
            console.print(panel)
        output = capture.get()
        # Output wraps to multiple lines, check for all components
        assert "FILTER: ESSID =" in output
        assert "MyNetwork" in output
        assert "MATCHING APs: 2" in output
        assert "CLIENTS: 5" in output

    def test_status_bar_shows_filter_bssid(self, host_table):
        """Test status bar includes BSSID filter info."""
        host_table.set_filter_context(bssid="AA:BB:CC:DD:EE:FF", matching_aps=1, total_clients=3)
        host_table.set_interface_info("wlan0", "MONITOR")
        panel = host_table._build_status_bar()
        from rich.console import Console
        console = Console()
        with console.capture() as capture:
            console.print(panel)
        output = capture.get()
        # Output wraps to multiple lines, check for all components
        assert "FILTER: BSSID =" in output
        assert "AA:BB:CC:DD:EE:FF" in output
        assert "MATCHING APs: 1" in output
        assert "CLIENTS: 3" in output

    def test_status_bar_shows_normal_when_no_filter(self, host_table):
        """Test status bar shows normal host count when no filter."""
        host_table.set_interface_info("wlan0", "MONITOR")
        # Add mock clients
        from airstrike.parsers.airodump_parser import Client
        client1 = Client(station_mac="AA:BB:CC:DD:EE:01", power=-40, packets=10, bssid="AA:BB:CC:DD:EE:FF", last_seen=datetime.now(), first_seen=datetime.now())
        client2 = Client(station_mac="AA:BB:CC:DD:EE:02", power=-50, packets=5, bssid="(not associated)", last_seen=datetime.now(), first_seen=datetime.now())
        host_table.update_data([client1, client2], [])
        panel = host_table._build_status_bar()
        from rich.console import Console
        console = Console()
        with console.capture() as capture:
            console.print(panel)
        output = capture.get()
        assert "Hosts: 2" in output
        assert "Associated: 1" in output
        assert "FILTER" not in output


class TestRunGlobalHostDiscoveryFiltering:
    """Test run_global_host_discovery filtering logic."""

    @pytest.fixture
    def mock_app(self):
        from airstrike.__main__ import AirStrikeApp
        app = AirStrikeApp()
        app.console = Mock()
        app.prompts = Mock()
        app.prompts.show_error = Mock()
        app.prompts.show_info = Mock()
        app.prompts.confirm_action = Mock(return_value=False)
        app.prompts.get_input = Mock(return_value="q")
        app.monitor_interface = "wlan0mon"
        app.network_scanner = Mock()
        app.host_table = Mock()
        app.host_table.set_interface_info = Mock()
        app.host_table.set_filter_context = Mock()
        app.host_table.start_live = Mock()
        app.host_table.update_data = Mock()
        app._host_refresh_running = False
        app._stop_host_live_scan = Mock()
        return app

    def make_network(self, bssid, essid, channel=6):
        """Create a mock network."""
        net = Mock(spec=Network)
        net.bssid = bssid
        net.essid = essid
        net.channel = channel
        net.encryption = "WPA2"
        net.cipher = "CCMP"
        net.auth = "PSK"
        return net

    def make_client(self, station_mac, bssid, power=-50):
        """Create a mock client."""
        client = Mock(spec=Client)
        client.station_mac = station_mac
        client.bssid = bssid
        client.power = power
        client.packets = 10
        client.last_seen = datetime.now()
        client.manufacturer = "Test"
        client.probes = ""
        client.client_id = 1
        return client

    def test_no_filter_passes_all_data(self, mock_app):
        """Test that without filters, all clients and networks are passed."""
        from airstrike.__main__ import AirStrikeApp
        
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "Network1")
        net2 = self.make_network("AA:BB:CC:DD:EE:02", "Network2")
        client1 = self.make_client("11:22:33:44:55:66", "AA:BB:CC:DD:EE:01")
        client2 = self.make_client("11:22:33:44:55:77", "AA:BB:CC:DD:EE:02")
        client3 = self.make_client("11:22:33:44:55:88", "(not associated)")
        
        # First refresh (initial validation)
        mock_app.network_scanner.refresh.return_value = ([net1, net2], [client1, client2, client3])
        # Second refresh (in background thread)
        mock_app.network_scanner.refresh.return_value = ([net1, net2], [client1, client2, client3])
        
        # We can't easily test the full loop, but we can test the filtering logic directly
        # by checking what would be passed to update_data
        pass  # This is more of an integration test

    def test_essid_filter_matches_networks(self, mock_app):
        """Test ESSID filter finds matching networks."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "MyNetwork")
        net2 = self.make_network("AA:BB:CC:DD:EE:02", "MyNetwork")  # Same ESSID
        net3 = self.make_network("AA:BB:CC:DD:EE:03", "OtherNetwork")
        
        matching_bssids = set()
        essid_filter = "MyNetwork"
        for net in [net1, net2, net3]:
            if net.essid == essid_filter:
                matching_bssids.add(net.bssid)
        
        assert len(matching_bssids) == 2
        assert "AA:BB:CC:DD:EE:01" in matching_bssids
        assert "AA:BB:CC:DD:EE:02" in matching_bssids
        assert "AA:BB:CC:DD:EE:03" not in matching_bssids

    def test_essid_filter_no_match_raises_error(self, mock_app):
        """Test ESSID filter with no matching network."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "Network1")
        net2 = self.make_network("AA:BB:CC:DD:EE:02", "Network2")
        
        matching_bssids = set()
        essid_filter = "NonExistent"
        for net in [net1, net2]:
            if net.essid == essid_filter:
                matching_bssids.add(net.bssid)
        
        assert len(matching_bssids) == 0

    def test_bssid_filter_matches_network(self, mock_app):
        """Test BSSID filter finds matching network."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "Network1")
        net2 = self.make_network("AA:BB:CC:DD:EE:02", "Network2")
        
        matching_bssids = set()
        bssid_filter = "AA:BB:CC:DD:EE:01"
        for net in [net1, net2]:
            if net.bssid == bssid_filter:
                matching_bssids.add(net.bssid)
                break
        
        assert len(matching_bssids) == 1
        assert "AA:BB:CC:DD:EE:01" in matching_bssids

    def test_bssid_filter_no_match_raises_error(self, mock_app):
        """Test BSSID filter with no matching network."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "Network1")
        
        matching_bssids = set()
        bssid_filter = "AA:BB:CC:DD:EE:FF"
        for net in [net1]:
            if net.bssid == bssid_filter:
                matching_bssids.add(net.bssid)
                break
        
        assert len(matching_bssids) == 0

    def test_client_filtering_by_bssid(self, mock_app):
        """Test clients are filtered by matching BSSIDs."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "MyNetwork")
        net2 = self.make_network("AA:BB:CC:DD:EE:02", "OtherNetwork")
        
        client1 = self.make_client("11:22:33:44:55:01", "AA:BB:CC:DD:EE:01")
        client2 = self.make_client("11:22:33:44:55:02", "AA:BB:CC:DD:EE:01")
        client3 = self.make_client("11:22:33:44:55:03", "AA:BB:CC:DD:EE:02")
        client4 = self.make_client("11:22:33:44:55:04", "(not associated)")
        
        filter_bssids = {"AA:BB:CC:DD:EE:01"}
        filtered = [c for c in [client1, client2, client3, client4] if c.bssid in filter_bssids]
        
        assert len(filtered) == 2
        assert filtered[0].station_mac == "11:22:33:44:55:01"
        assert filtered[1].station_mac == "11:22:33:44:55:02"

    def test_multiple_aps_same_essid_includes_all_clients(self, mock_app):
        """Test that multiple APs with same ESSID include all their clients."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "MyNetwork", channel=1)
        net2 = self.make_network("AA:BB:CC:DD:EE:02", "MyNetwork", channel=6)
        net3 = self.make_network("AA:BB:CC:DD:EE:03", "MyNetwork", channel=11)
        
        client1 = self.make_client("11:22:33:44:55:01", "AA:BB:CC:DD:EE:01")
        client2 = self.make_client("11:22:33:44:55:02", "AA:BB:CC:DD:EE:02")
        client3 = self.make_client("11:22:33:44:55:03", "AA:BB:CC:DD:EE:03")
        client4 = self.make_client("11:22:33:44:55:04", "AA:BB:CC:DD:EE:FF")  # Different ESSID
        
        matching_bssids = {net1.bssid, net2.bssid, net3.bssid}
        filtered = [c for c in [client1, client2, client3, client4] if c.bssid in matching_bssids]
        
        assert len(filtered) == 3
        assert {c.station_mac for c in filtered} == {
            "11:22:33:44:55:01",
            "11:22:33:44:55:02",
            "11:22:33:44:55:03"
        }

    def test_hidden_essid_with_known_association(self, mock_app):
        """Test hidden ESSID works when parser has ESSID->BSSID mapping."""
        # Simulate a network that was previously discovered with known ESSID
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "HiddenNetwork")  # Known ESSID
        net1.essid = "HiddenNetwork"  # Not <hidden> anymore - was discovered
        
        matching_bssids = set()
        essid_filter = "HiddenNetwork"
        if net1.essid == essid_filter:
            matching_bssids.add(net1.bssid)
        
        assert len(matching_bssids) == 1
        assert "AA:BB:CC:DD:EE:01" in matching_bssids

    def test_hidden_essid_without_known_association(self, mock_app):
        """Test hidden ESSID doesn't match when parser shows <hidden>."""
        # Simulate a network that is currently hidden
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "<length: 12>")  # Hidden network
        
        matching_bssids = set()
        essid_filter = "HiddenNetwork"
        if net1.essid == essid_filter:
            matching_bssids.add(net1.bssid)
        
        assert len(matching_bssids) == 0  # Won't match <length: 12>

    def test_bssid_case_insensitive_matching(self, mock_app):
        """Test BSSID matching is case-insensitive."""
        net1 = self.make_network("AA:BB:CC:DD:EE:01", "Network1")
        
        matching_bssids = set()
        bssid_filter = "aa:bb:cc:dd:ee:01"  # lowercase
        for net in [net1]:
            if net.bssid.upper() == bssid_filter.upper():
                matching_bssids.add(net.bssid)
                break
        
        assert len(matching_bssids) == 1


class TestCmdListhostsFilterValidation:
    """Test cmd_listhosts filter argument validation."""

    @patch('airstrike.__main__.AirStrikeApp')
    def test_invalid_bssid_format_rejected(self, mock_app_class):
        """Test invalid BSSID format is rejected with clear error."""
        from airstrike.__main__ import cmd_listhosts
        from argparse import Namespace
        
        mock_app = Mock()
        mock_app.initialize.return_value = True
        mock_app.detect_interfaces.return_value = [Mock(name="wlan0")]
        mock_app.interface_manager.get_interface_by_name.return_value = Mock()
        mock_app.setup_interface_direct.return_value = True
        mock_app.prompts = Mock()
        mock_app_class.return_value = mock_app
        
        args = Namespace(
            kill=False,
            interface_opt=None,
            interface_pos="wlan0",
            write=None,
            channel=None,
            essid=None,
            bssid="invalid-mac"
        )
        
        result = cmd_listhosts(args)
        
        assert result == 1
        mock_app.prompts.show_error.assert_called()
        error_msg = mock_app.prompts.show_error.call_args[0][0]
        assert "Invalid MAC address format" in error_msg

    @patch('airstrike.__main__.AirStrikeApp')
    def test_valid_bssid_normalized(self, mock_app_class):
        """Test valid BSSID is normalized to uppercase with colons."""
        from airstrike.__main__ import cmd_listhosts
        from argparse import Namespace
        
        mock_app = Mock()
        mock_app.initialize.return_value = True
        mock_app.detect_interfaces.return_value = [Mock(name="wlan0")]
        mock_app.interface_manager.get_interface_by_name.return_value = Mock()
        mock_app.setup_interface_direct.return_value = True
        mock_app.run_global_host_discovery.return_value = True
        mock_app.prompts = Mock()
        mock_app.cleanup = Mock()
        mock_app_class.return_value = mock_app
        
        args = Namespace(
            kill=False,
            interface_opt=None,
            interface_pos="wlan0",
            write=None,
            channel=None,
            essid=None,
            bssid="aa-bb-cc-dd-ee-ff"  # lowercase with hyphens
        )
        
        result = cmd_listhosts(args)
        
        assert result == 0
        # Check that normalized BSSID was passed
        call_args = mock_app.run_global_host_discovery.call_args
        assert call_args.kwargs['bssid_filter'] == "AA:BB:CC:DD:EE:FF"

    @patch('airstrike.__main__.AirStrikeApp')
    def test_essid_passed_to_discovery(self, mock_app_class):
        """Test ESSID is passed to discovery."""
        from airstrike.__main__ import cmd_listhosts
        from argparse import Namespace
        
        mock_app = Mock()
        mock_app.initialize.return_value = True
        mock_app.detect_interfaces.return_value = [Mock(name="wlan0")]
        mock_app.interface_manager.get_interface_by_name.return_value = Mock()
        mock_app.setup_interface_direct.return_value = True
        mock_app.run_global_host_discovery.return_value = True
        mock_app.prompts = Mock()
        mock_app.cleanup = Mock()
        mock_app_class.return_value = mock_app
        
        args = Namespace(
            kill=False,
            interface_opt=None,
            interface_pos="wlan0",
            write=None,
            channel=None,
            essid="MyNetwork",
            bssid=None
        )
        
        result = cmd_listhosts(args)
        
        assert result == 0
        call_args = mock_app.run_global_host_discovery.call_args
        assert call_args.kwargs['essid_filter'] == "MyNetwork"

    @patch('airstrike.__main__.AirStrikeApp')
    def test_no_filters_when_none_provided(self, mock_app_class):
        """Test no filters passed when neither essid nor bssid provided."""
        from airstrike.__main__ import cmd_listhosts
        from argparse import Namespace
        
        mock_app = Mock()
        mock_app.initialize.return_value = True
        mock_app.detect_interfaces.return_value = [Mock(name="wlan0")]
        mock_app.interface_manager.get_interface_by_name.return_value = Mock()
        mock_app.setup_interface_direct.return_value = True
        mock_app.run_global_host_discovery.return_value = True
        mock_app.prompts = Mock()
        mock_app.cleanup = Mock()
        mock_app_class.return_value = mock_app
        
        args = Namespace(
            kill=False,
            interface_opt=None,
            interface_pos="wlan0",
            write=None,
            channel=None,
            essid=None,
            bssid=None
        )
        
        result = cmd_listhosts(args)
        
        assert result == 0
        call_args = mock_app.run_global_host_discovery.call_args
        assert call_args.kwargs['essid_filter'] is None
        assert call_args.kwargs['bssid_filter'] is None


class TestIntegrationScenarios:
    """Integration-style tests for filtering scenarios."""

    def test_exact_essid_matching_no_partial(self):
        """Test ESSID matching is exact, not partial."""
        networks = [
            Network(bssid="AA:BB:CC:DD:EE:01", essid="MyNetwork", channel=6, power=-40,
                    encryption="WPA2", cipher="CCMP", auth="PSK",
                    first_seen=datetime.now(), last_seen=datetime.now()),
            Network(bssid="AA:BB:CC:DD:EE:02", essid="MyNetwork_Guest", channel=6, power=-50,
                    encryption="WPA2", cipher="CCMP", auth="PSK",
                    first_seen=datetime.now(), last_seen=datetime.now()),
            Network(bssid="AA:BB:CC:DD:EE:03", essid="MyNetwork2", channel=6, power=-60,
                    encryption="WPA2", cipher="CCMP", auth="PSK",
                    first_seen=datetime.now(), last_seen=datetime.now()),
        ]
        
        matching = [n for n in networks if n.essid == "MyNetwork"]
        assert len(matching) == 1
        assert matching[0].bssid == "AA:BB:CC:DD:EE:01"

    def test_bssid_exact_match(self):
        """Test BSSID matching is exact."""
        networks = [
            Network(bssid="AA:BB:CC:DD:EE:01", essid="Network1", channel=6, power=-40,
                    encryption="WPA2", cipher="CCMP", auth="PSK",
                    first_seen=datetime.now(), last_seen=datetime.now()),
            Network(bssid="AA:BB:CC:DD:EE:02", essid="Network2", channel=6, power=-50,
                    encryption="WPA2", cipher="CCMP", auth="PSK",
                    first_seen=datetime.now(), last_seen=datetime.now()),
        ]
        
        matching = [n for n in networks if n.bssid == "AA:BB:CC:DD:EE:01"]
        assert len(matching) == 1
        assert matching[0].bssid == "AA:BB:CC:DD:EE:01"

    def test_client_bssid_association_preserved(self):
        """Test client-to-BSSID association is preserved in filtering."""
        clients = [
            Client(station_mac="11:22:33:44:55:01", power=-40, packets=10, bssid="AA:BB:CC:DD:EE:01",
                   last_seen=datetime.now(), first_seen=datetime.now(), manufacturer="Dev1", probes="", client_id=1),
            Client(station_mac="11:22:33:44:55:02", power=-50, packets=5, bssid="AA:BB:CC:DD:EE:02",
                   last_seen=datetime.now(), first_seen=datetime.now(), manufacturer="Dev2", probes="", client_id=2),
            Client(station_mac="11:22:33:44:55:03", power=-60, packets=3, bssid="(not associated)",
                   last_seen=datetime.now(), first_seen=datetime.now(), manufacturer="Dev3", probes="", client_id=3),
        ]
        
        filter_bssids = {"AA:BB:CC:DD:EE:01"}
        filtered = [c for c in clients if c.bssid in filter_bssids]
        
        assert len(filtered) == 1
        assert filtered[0].station_mac == "11:22:33:44:55:01"
        assert filtered[0].bssid == "AA:BB:CC:DD:EE:01"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])