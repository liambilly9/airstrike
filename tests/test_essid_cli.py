"""Tests for the explicit ``-show`` CLI activation command (AP-centered)."""

from datetime import datetime
from unittest.mock import Mock

import pytest

from airstrike.__main__ import AirStrikeApp
from airstrike.core.selection_parser import (
    SelectionParser,
    ShowCommand,
    parse_show_command,
)
from airstrike.parsers.airodump_parser import Client, Network


TARGET = "AA:BB:CC:DD:EE:01"
OTHER_BSSID = "99:88:77:66:55:44"


def make_network():
    now = datetime(2026, 1, 1, 12, 0, 0)
    return Network(
        bssid=TARGET,
        essid="<hidden>",
        channel=6,
        power=-42,
        encryption="WPA2",
        cipher="CCMP",
        auth="PSK",
        first_seen=now,
        last_seen=now,
        id_length=5,
    )


def make_client(client_id=1, station_mac="11:22:33:44:55:66", bssid=TARGET):
    now = datetime(2026, 1, 1, 12, 0, 0)
    return Client(
        station_mac=station_mac,
        bssid=bssid,
        power=-50,
        packets=10,
        first_seen=now,
        last_seen=now,
        client_id=client_id,
    )


class FakePrompts:
    def __init__(self):
        self.errors = []
        self.warnings = []
        self.infos = []

    def show_error(self, message):
        self.errors.append(message)

    def show_warning(self, message):
        self.warnings.append(message)

    def show_info(self, message):
        self.infos.append(message)


def make_app(network=None):
    """Build an AirStrikeApp without running hardware/tool initialization."""
    app = AirStrikeApp.__new__(AirStrikeApp)
    app.prompts = FakePrompts()
    app.selected_network = network
    app.run_essid_reveal = Mock(return_value=None)
    return app


# ---------------------------------------------------------------------------
# 1-3: command parsing (AP-centered: only -show supported)
# ---------------------------------------------------------------------------

class TestShowCommandParsing:
    @pytest.mark.parametrize("raw", ["-show", " -show ", "-SHOW", "-Show"])
    def test_network_wide_show_command(self, raw):
        command = parse_show_command(raw)

        assert isinstance(command, ShowCommand)
        assert command.valid is True
        assert command.mode == "network"
        assert command.raw_input.strip().lower() == "-show"

    def test_n_show_selects_network_and_runs_reveal(self):
        """N-show selects network N and starts AP-centered ESSID reveal."""
        for good in ("1-show", "2-show", "99-show"):
            command = parse_show_command(good)
            assert command is not None
            assert command.valid is True
            assert command.mode == "network"
            assert command.network_index == int(good.split("-")[0])

    @pytest.mark.parametrize(
        "raw",
        ["1[4]-show", "show", "-show 2", "1-show,2-show", "1-show[4]", "1 -show", "abc-show"],
    )
    def test_malformed_show_syntax_is_rejected_with_guidance(self, raw):
        command = parse_show_command(raw)

        assert command is not None
        assert command.valid is False
        assert "-show" in command.error

    @pytest.mark.parametrize(
        "raw",
        ["1", "1,2,3", "1[4]", "1[100],2[1000]", "q", "quit", "", "  "],
    )
    def test_normal_input_is_not_treated_as_show(self, raw):
        assert parse_show_command(raw) is None

    def test_existing_packet_count_syntax_is_unchanged(self):
        parser = SelectionParser(max_index=10)
        result = parser.parse_client_selection("1[4],2[1000]", 10)

        assert result.valid is True
        assert result.get_indices() == [1, 2]
        assert result.get_counts() == [4, 1000]


# ---------------------------------------------------------------------------
# 4-6: application dispatch and validation (AP-centered)
# ---------------------------------------------------------------------------

class TestShowCommandDispatch:
    def test_network_show_dispatches_network_mode(self):
        app = make_app(make_network())

        handled = app.handle_show_command("-show")

        assert handled is True
        app.run_essid_reveal.assert_called_once_with()

    def test_show_pauses_and_resumes_network_live_display(self):
        """When at network level, -show pauses network table."""
        class FakeTable:
            def __init__(self):
                self.live = True
                self.stops = 0
                self.starts = []

            @property
            def is_live(self):
                return self.live

            def stop_live(self):
                self.stops += 1
                self.live = False

            def start_live(self, refresh_rate=1.0):
                self.starts.append(refresh_rate)
                self.live = True

        app = make_app(make_network())
        app.network_table = FakeTable()
        app._running_refresh = True

        app.handle_show_command("-show")

        assert app.network_table.stops == 1
        assert app.network_table.starts == [2.0]
        assert app.network_table.is_live is True

    def test_show_pauses_and_resumes_client_live_display(self):
        """When at client level, -show pauses client table."""
        class FakeTable:
            def __init__(self):
                self.live = True
                self.stops = 0
                self.starts = []

            @property
            def is_live(self):
                return self.live

            def stop_live(self):
                self.stops += 1
                self.live = False

            def start_live(self, refresh_rate=1.0):
                self.starts.append(refresh_rate)
                self.live = True

        app = make_app(make_network())
        app.client_table = FakeTable()
        app._client_refresh_running = True

        app.handle_show_command("-show")

        assert app.client_table.stops == 1
        assert app.client_table.starts == [2.0]
        assert app.client_table.is_live is True

    def test_show_does_not_restart_live_display_after_scan_was_frozen(self):
        class FakeTable:
            def __init__(self):
                self.live = True
                self.stops = 0
                self.starts = 0

            @property
            def is_live(self):
                return self.live

            def stop_live(self):
                self.stops += 1
                self.live = False

            def start_live(self, refresh_rate=1.0):
                self.starts += 1
                self.live = True

        app = make_app(make_network())
        app.network_table = FakeTable()
        app._running_refresh = False

        app.handle_show_command("-show")

        assert app.network_table.stops == 1
        assert app.network_table.starts == 0

    def test_show_requires_a_selected_network(self):
        app = make_app(network=None)

        handled = app.handle_show_command("-show")

        assert handled is True
        app.run_essid_reveal.assert_not_called()
        assert "Select a network" in app.prompts.errors[0]

    def test_invalid_show_syntax_reports_error_and_does_not_start_capture(self):
        app = make_app(make_network())

        handled = app.handle_show_command("1[4]-show")

        assert handled is True
        app.run_essid_reveal.assert_not_called()
        assert "Invalid ESSID reveal syntax" in app.prompts.errors[0]

    def test_ordinary_selection_is_not_intercepted(self):
        app = make_app(make_network())

        handled = app.handle_show_command("1[100]")

        assert handled is False
        app.run_essid_reveal.assert_not_called()
        assert app.prompts.errors == []

    def test_n_show_selects_network_and_runs_reveal(self):
        """N-show selects network N and starts AP-centered ESSID reveal."""
        net1 = make_network()
        net2 = Network(
            bssid="AA:BB:CC:DD:EE:02",
            essid="<hidden>",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime(2026, 1, 1, 12, 0, 0),
            last_seen=datetime(2026, 1, 1, 12, 0, 0),
            id_length=5,
        )
        
        class FakeParser:
            def get_network_by_id(self, idx):
                return {1: net1, 2: net2}.get(idx)
        
        app = make_app(network=net1)
        app.network_scanner = type('obj', (object,), {'parser': FakeParser()})()
        
        handled = app.handle_show_command("2-show")
        
        assert handled is True
        assert app.selected_network == net2
        app.run_essid_reveal.assert_called_once_with()