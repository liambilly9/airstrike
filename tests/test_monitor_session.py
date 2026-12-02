"""Tests for the client-monitoring session: prompt routing, classification
modes end-to-end, deauth burst triggering, and resource cleanup."""

import io
from datetime import datetime
from unittest.mock import Mock, call

import pytest
from rich.console import Console

from airstrike.__main__ import AirStrikeApp
from airstrike.core.client_monitor import (
    STATUS_PROTECTED,
    STATUS_UNAPPROVED,
    STATUS_TARGET,
    STATUS_APPROVED,
)
from airstrike.core.monitor_command import parse_monitor_command
from airstrike.parsers.airodump_parser import Client, Network


AP_BSSID = "AA:BB:CC:DD:EE:FF"
CLIENT_A = "11:22:33:44:55:66"
CLIENT_B = "22:33:44:55:66:77"
CLIENT_C = "33:44:55:66:77:88"
NOW_DT = datetime(2026, 1, 1, 12, 0, 0)


@pytest.fixture(autouse=True)
def fast_detection_wait(monkeypatch):
    """Shorten the initial client-detection wait so tests run quickly."""
    import airstrike.__main__ as m
    monkeypatch.setattr(m, "MONITOR_DETECTION_WAIT_SECONDS", 0.01)


class FakePrompts:
    """Scripted prompt responses with recorded output."""

    def __init__(self, inputs=None, confirms=None):
        self.inputs = list(inputs or [])
        self.confirms = list(confirms or [])
        self.errors = []
        self.warnings = []
        self.infos = []
        self.successes = []
        self.confirm_questions = []

    def get_input(self, prompt="", default="", password=False):
        if not self.inputs:
            raise EOFError
        item = self.inputs.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            # Blocking input: resolves when the callable returns, letting a
            # test wait for a background thread's action before answering
            item = item()
        return item

    def confirm_action(self, message, default=True):
        self.confirm_questions.append(message)
        if not self.confirms:
            return False
        return self.confirms.pop(0)

    def show_error(self, message):
        self.errors.append(message)

    def show_warning(self, message):
        self.warnings.append(message)

    def show_info(self, message):
        self.infos.append(message)

    def show_success(self, message):
        self.successes.append(message)


def make_network():
    return Network(
        bssid=AP_BSSID,
        essid="TestNet",
        channel=6,
        power=-42,
        encryption="WPA2",
        cipher="CCMP",
        auth="PSK",
        first_seen=NOW_DT,
        last_seen=NOW_DT,
        id_length=5,
    )


def make_client(station_mac, packets=10):
    return Client(
        station_mac=station_mac,
        bssid=AP_BSSID,
        power=-50,
        packets=packets,
        first_seen=NOW_DT,
        last_seen=NOW_DT,
    )


def make_app(lookup_network=None, inputs=None, confirms=None,
             selected="unset") -> AirStrikeApp:
    """Build an AirStrikeApp without hardware initialization.

    ``lookup_network`` is returned by the scanner's ``get_network_by_id``;
    ``selected`` pre-sets ``selected_network`` (defaults to unset/None).
    """
    if selected == "unset":
        selected = None
    app = AirStrikeApp.__new__(AirStrikeApp)
    app.console = Console(file=io.StringIO(), width=200, force_terminal=False)
    app.prompts = FakePrompts(inputs=inputs, confirms=confirms)
    app.selected_network = selected
    app.selected_interface = None
    app.monitor_interface = "wlan0mon"
    app.pending_monitor_command = None
    app.network_table = Mock()
    app.network_scanner = Mock()
    app.network_scanner.refresh.return_value = ([], Mock())
    app.network_scanner.parser.get_network_by_id = Mock(return_value=lookup_network)
    app.client_scanner = Mock()
    app.client_scanner.refresh.return_value = []
    return app


# ---------------------------------------------------------------------------
# Network-prompt routing
# ---------------------------------------------------------------------------

class TestNetworkPromptRouting:
    def _run_discovery(self, app):
        # Stop the scan-loop pieces that touch hardware
        app.network_scanner.start_scan.return_value = Mock()
        return app.run_network_discovery()

    def test_monitor_command_selects_network_and_pends_session(self):
        network = make_network()
        app = make_app(
            lookup_network=network,
            inputs=["2[1000] --protect AA:BB:CC:DD:EE:FF 11:22:33:44:55:66"],
            confirms=[True],
        )
        result = self._run_discovery(app)
        assert result is True
        assert app.selected_network is network
        assert app.pending_monitor_command is not None
        assert app.pending_monitor_command.mode == "protect"
        assert app.pending_monitor_command.packet_count == 1000
        assert app.pending_monitor_command.macs == [
            "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66",
        ]

    def test_deauth_monitor_command_pends_session(self):
        app = make_app(
            lookup_network=make_network(),
            inputs=["2[500] --deauth 11:22:33:44:55:66"],
            confirms=[True],
        )
        self._run_discovery(app)
        assert app.pending_monitor_command.mode == "deauth"
        assert app.pending_monitor_command.packet_count == 500

    def test_all_clients_command_pends_session(self):
        app = make_app(
            lookup_network=make_network(),
            inputs=["2[1000]"],
            confirms=[True],
        )
        self._run_discovery(app)
        assert app.pending_monitor_command.mode == "all"
        assert app.pending_monitor_command.macs == []

    def test_plain_selection_does_not_start_monitoring(self):
        network = make_network()
        app = make_app(
            lookup_network=network,
            inputs=["2"],
            confirms=[True],
        )
        result = self._run_discovery(app)
        assert result is True
        assert app.selected_network is network
        assert app.pending_monitor_command is None

    def test_declined_confirmation_does_not_select(self):
        app = make_app(
            lookup_network=make_network(),
            inputs=["2[1000] --protect 11:22:33:44:55:66"],
            confirms=[False],
        )
        self._run_discovery(app)
        assert app.selected_network is None
        assert app.pending_monitor_command is None

    def test_invalid_monitor_syntax_shows_error_no_fallback(self):
        app = make_app(
            lookup_network=make_network(),
            inputs=["2[0]", "q"],
        )
        self._run_discovery(app)
        assert len(app.prompts.errors) == 1
        assert "positive integer" in app.prompts.errors[0]
        assert app.pending_monitor_command is None
        # network ID 2 must NOT have been selected via fallback
        assert app.selected_network is None

    def test_conflicting_flags_shows_error_no_fallback(self):
        app = make_app(
            lookup_network=make_network(),
            inputs=["2 --protect 11:22:33:44:55:66 --deauth 22:33:44:55:66:77", "q"],
        )
        self._run_discovery(app)
        assert app.prompts.errors
        assert "mutually exclusive" in app.prompts.errors[0]
        assert app.selected_network is None
        assert app.pending_monitor_command is None

    def test_invalid_mac_shows_error_no_fallback(self):
        app = make_app(
            lookup_network=make_network(),
            inputs=["2 --protect not-a-mac", "q"],
        )
        self._run_discovery(app)
        assert app.prompts.errors
        assert app.selected_network is None

    def test_monitor_command_with_unknown_network_id(self):
        app = make_app(
            lookup_network=None,  # get_network_by_id returns None
            inputs=["5[1000]", "q"],
        )
        self._run_discovery(app)
        assert "Invalid network ID" in app.prompts.errors
        assert app.pending_monitor_command is None

    def test_monitor_syntax_still_works_while_scan_frozen(self):
        # First Ctrl+C freezes the scan; monitor command must still be accepted
        network = make_network()
        app = make_app(
            lookup_network=network,
            inputs=[KeyboardInterrupt(), "2[1000] --protect 11:22:33:44:55:66"],
            confirms=[True],
        )
        self._run_discovery(app)
        assert app.pending_monitor_command.mode == "protect"


# ---------------------------------------------------------------------------
# Monitoring session (run_client_monitoring)
# ---------------------------------------------------------------------------

class TestMonitoringSession:
    def _start_scan_args(self, app):
        return app.client_scanner.start_client_scan.call_args

    def test_all_mode_classifies_live(self):
        app = make_app(
            selected=make_network(),
            inputs=["q"],
        )
        app.client_scanner.refresh.return_value = [make_client(CLIENT_A), make_client(CLIENT_B)]
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        # Session resources released
        app.client_scanner.stop_client_scan.assert_called()
        assert app._monitor_refresh_running is False
        assert not app._monitor_table.is_live
        assert app.pending_monitor_command is None

    def test_scan_locked_to_selected_ap(self):
        network = make_network()
        app = make_app(selected=network, inputs=["q"])
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        args, kwargs = self._start_scan_args(app)
        assert kwargs["network"] is network
        assert kwargs["interface"] == "wlan0mon"

    def test_scan_failure_shows_error(self):
        app = make_app(selected=make_network(), inputs=["q"])
        app.client_scanner.start_client_scan.side_effect = RuntimeError("boom")
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        assert any("boom" in e for e in app.prompts.errors)
        app.client_scanner.stop_client_scan.assert_not_called()

    def test_deauth_mode_enforcement_sent_after_confirmation(self):
        # Budget is shared (floor) among the listed targets: 1000 for
        # 2 targets = 500 each, transmitted asynchronously
        app = make_app(
            selected=make_network(),
            inputs=["q"],
            confirms=[True],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[1000] --deauth 11:22:33:44:55:66 22:33:44:55:66:77"))
        app._send_monitor_deauth.assert_called_once_with(
            [("11:22:33:44:55:66", 500), ("22:33:44:55:66:77", 500)]
        )
        assert app._monitor_table.deauth_budget_sent == 1000
        # Budget exhausted inline: no background enforcement needed
        assert app._monitor_deauth_remaining == 0
        assert not app._monitor_enforcement_running
        # The enabled decision is echoed visibly before the live table resumes
        assert any(
            "Deauth enabled" in i for i in app.prompts.successes
        )
        assert any(
            "budget complete" in i.lower() for i in app.prompts.successes
        )

    def test_deauth_mode_enforcement_skipped_when_declined(self):
        app = make_app(
            selected=make_network(),
            inputs=["q"],
            confirms=[False],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[1000] --deauth 11:22:33:44:55:66"))
        app._send_monitor_deauth.assert_not_called()
        assert app._monitor_deauth_remaining == 1000
        assert not app._monitor_table.deauth_budget_sent
        assert any("press 'd'" in i for i in app.prompts.infos)

    def test_deauth_mode_manual_send_with_d_key(self):
        app = make_app(
            selected=make_network(),
            inputs=["d", "q"],
            confirms=[False, True],  # decline enforcement, confirm 'd' send
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[100] --deauth 11:22:33:44:55:66"))
        app._send_monitor_deauth.assert_called_once_with(
            [("11:22:33:44:55:66", 100)]
        )

    def test_all_mode_enforcement_offered_and_sent(self):
        # In all mode enforcement targets the clients detected during the
        # initial wait window, with the budget shared among them
        app = make_app(
            selected=make_network(),
            inputs=["q"],
            confirms=[True],
        )
        app._send_monitor_deauth = Mock()
        app.client_scanner.refresh.return_value = [
            make_client(CLIENT_A), make_client(CLIENT_B),
        ]
        app.run_client_monitoring(parse_monitor_command("2[100]"))
        app._send_monitor_deauth.assert_called_once_with(
            [(CLIENT_A, 50), (CLIENT_B, 50)]
        )
        assert app._monitor_table.deauth_budget_sent == 100

    def test_all_mode_enforcement_declined_skips(self):
        app = make_app(
            selected=make_network(),
            inputs=["q"],
            confirms=[],  # declined
        )
        app._send_monitor_deauth = Mock()
        app.client_scanner.refresh.return_value = [make_client(CLIENT_A)]
        app.run_client_monitoring(parse_monitor_command("2[100]"))
        app._send_monitor_deauth.assert_not_called()
        assert not app._monitor_table.deauth_budget_sent
        assert any(
            "press 'd'" in i for i in app.prompts.infos
        )

    def test_d_key_in_all_mode_sends_remaining_budget(self):
        # Enforcement declined at start; 'd' shares the remaining budget
        app = make_app(
            selected=make_network(),
            inputs=["d", "q"],
            confirms=[False, True],  # decline enforcement, confirm 'd' send
        )
        app._send_monitor_deauth = Mock()
        app.client_scanner.refresh.return_value = [
            make_client(CLIENT_A), make_client(CLIENT_B),
        ]
        app.run_client_monitoring(parse_monitor_command("2[100]"))
        app._send_monitor_deauth.assert_called_once_with(
            [(CLIENT_A, 50), (CLIENT_B, 50)]
        )
        assert app._monitor_table.deauth_budget_sent == 100

    def test_d_key_in_protect_mode_excludes_protected_clients(self):
        # Enforcement declined; manual 'd' attacks only unapproved B
        app = make_app(
            selected=make_network(),
            inputs=["d", "q"],
            confirms=[False, True],
        )
        app._send_monitor_deauth = Mock()
        app.client_scanner.refresh.return_value = [
            make_client(CLIENT_A), make_client(CLIENT_B),
        ]
        app.run_client_monitoring(
            parse_monitor_command(f"2[100] --protect {CLIENT_A}")
        )
        # Only the unapproved client B is attacked; A is protected
        app._send_monitor_deauth.assert_called_once_with([(CLIENT_B, 100)])

    def test_d_key_with_no_unapproved_clients_shows_info(self):
        app = make_app(
            selected=make_network(),
            inputs=["d", "q"],
            confirms=[False],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[100]"))
        app._send_monitor_deauth.assert_not_called()
        assert any(
            "No unapproved clients detected" in i for i in app.prompts.infos
        )

    def test_d_key_deauth_mode_uses_listed_macs(self):
        app = make_app(
            selected=make_network(),
            inputs=["d", "q"],
            confirms=[False, True],  # decline enforcement, confirm 'd' send
        )
        app._send_monitor_deauth = Mock()
        # Detected client is NOT in the target list — must not be attacked
        app.client_scanner.refresh.return_value = [make_client(CLIENT_B)]
        app.run_client_monitoring(parse_monitor_command(f"2[100] --deauth {CLIENT_A}"))
        app._send_monitor_deauth.assert_called_once_with([(CLIENT_A, 100)])

    def test_monitor_deauth_is_purely_asynchronous(self):
        # No sync/async or per-target prompts: the single enable-deauth
        # confirm dispatches straight to the async monitor deauth runner
        app = make_app(
            selected=make_network(),
            inputs=["q"],
            confirms=[True],
        )
        app._choose_attack_mode = Mock()
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(
            parse_monitor_command("2[100] --deauth 11:22:33:44:55:66 22:33:44:55:66:77")
        )
        app._choose_attack_mode.assert_not_called()
        app._send_monitor_deauth.assert_called_once()
        # No "attack mode" / "proceed" questions were asked
        assert all(
            "attack mode" not in q.lower() and "proceed" not in q.lower()
            for q in app.prompts.confirm_questions
        )

    def test_single_target_d_key_needs_no_extra_prompts(self):
        app = make_app(
            selected=make_network(),
            inputs=["d", "q"],
            confirms=[False, True],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command(f"2[100] --deauth {CLIENT_A}"))
        # 'd' confirm consumed; no extra input needed for attack mode
        assert len(app.prompts.inputs) == 0
        app._send_monitor_deauth.assert_called_once_with([(CLIENT_A, 100)])

    def test_q_cancels_session(self):
        app = make_app(selected=make_network(), inputs=["q"])
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        app.client_scanner.stop_client_scan.assert_called()
        assert app._monitor_refresh_running is False

    def test_ctrl_c_cancels_session(self):
        app = make_app(selected=make_network(), inputs=[KeyboardInterrupt()])
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        app.client_scanner.stop_client_scan.assert_called()
        assert app._monitor_refresh_running is False

    def test_ctrl_c_first_press_stops_scan_session_continues(self):
        # First Ctrl+C stops the scan; second one ends the session
        app = make_app(
            selected=make_network(),
            inputs=[KeyboardInterrupt(), KeyboardInterrupt()],
        )
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        app.client_scanner.stop_client_scan.assert_called()
        assert app._monitor_refresh_running is False

    def test_eof_ends_session(self):
        app = make_app(selected=make_network(), inputs=[EOFError()])
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        app.client_scanner.stop_client_scan.assert_called()

    def test_classifications_reach_monitor_table(self):
        app = make_app(selected=make_network(), inputs=["q"])
        app.client_scanner.refresh.return_value = [
            make_client(CLIENT_A), make_client(CLIENT_B),
        ]
        app.run_client_monitoring(parse_monitor_command("2 --protect 11:22:33:44:55:66"))
        entries = {e.client.station_mac: e for e in app._monitor_table.entries}
        assert entries[CLIENT_A].status == STATUS_PROTECTED
        assert entries[CLIENT_B].status == STATUS_UNAPPROVED

    def test_deauth_mode_classifications_reach_monitor_table(self):
        app = make_app(
            selected=make_network(),
            inputs=["q"],
            confirms=[False],
        )
        app._run_deauth_sync = Mock()
        app.client_scanner.refresh.return_value = [
            make_client(CLIENT_A), make_client(CLIENT_C),
        ]
        app.run_client_monitoring(parse_monitor_command("2 --deauth 11:22:33:44:55:66"))
        entries = {e.client.station_mac: e for e in app._monitor_table.entries}
        assert entries[CLIENT_A].status == STATUS_TARGET
        assert entries[CLIENT_C].status == STATUS_APPROVED

    def test_no_network_selected_aborts(self):
        app = make_app(selected=None, inputs=["q"])
        app.run_client_monitoring(parse_monitor_command("2[1000]"))
        assert app.prompts.errors
        app.client_scanner.start_client_scan.assert_not_called()


# ---------------------------------------------------------------------------
# Deauth budget sharing
# ---------------------------------------------------------------------------

class TestShareDeauthBudget:
    def test_budget_shared_with_integer_division(self):
        # 200 packets for 3 clients -> 66 each (66*3=198), 2 kept back
        from airstrike.__main__ import share_deauth_budget
        targets, used = share_deauth_budget(["a", "b", "c"], 200)
        assert targets == [("a", 66), ("b", 66), ("c", 66)]
        assert used == 198

    def test_exact_division_uses_whole_budget(self):
        from airstrike.__main__ import share_deauth_budget
        targets, used = share_deauth_budget(["a", "b", "c", "d"], 100)
        assert targets == [("a", 25), ("b", 25), ("c", 25), ("d", 25)]
        assert used == 100

    def test_fewer_packets_than_clients_gives_one_each(self):
        # 2 packets left, 5 clients -> 1 packet to the first 2 clients so
        # the budget is never stranded
        from airstrike.__main__ import share_deauth_budget
        targets, used = share_deauth_budget(
            ["a", "b", "c", "d", "e"], 2
        )
        assert targets == [("a", 1), ("b", 1)]
        assert used == 2

    def test_single_client_gets_entire_budget(self):
        from airstrike.__main__ import share_deauth_budget
        targets, used = share_deauth_budget(["a"], 200)
        assert targets == [("a", 200)]
        assert used == 200


# ---------------------------------------------------------------------------
# Continuous enforcement cycles
# ---------------------------------------------------------------------------

class TestEnforcementCycles:
    def _make_app_with_clients(self, clients, inputs, confirms):
        app = make_app(selected=make_network(), inputs=inputs, confirms=confirms)
        app.client_scanner.refresh.return_value = clients
        return app

    def test_remaining_budget_reshared_in_background_cycles(self, monkeypatch):
        # 7 packets, 3 clients: first cycle sends 2 each (6 used), then the
        # background cycle re-shares the remaining 1 (fewer than clients,
        # so 1 packet to the first remaining client) and stops
        import threading

        import airstrike.__main__ as m
        monkeypatch.setattr(m, "MONITOR_ENFORCE_INTERVAL_SECONDS", 0.01)

        second_cycle_done = threading.Event()
        calls = []

        def fake_send(targets):
            calls.append(targets)
            if len(calls) >= 2:
                second_cycle_done.set()

        app = self._make_app_with_clients(
            [make_client(CLIENT_A), make_client(CLIENT_B),
             make_client(CLIENT_C)],
            # Block on 'q' until the background cycle has transmitted
            inputs=[lambda: (second_cycle_done.wait(10), "q")[1]],
            confirms=[True],
        )
        app._send_monitor_deauth = fake_send
        app.run_client_monitoring(parse_monitor_command("2[7]"))
        assert calls == [
            [(CLIENT_A, 2), (CLIENT_B, 2), (CLIENT_C, 2)],
            [(CLIENT_A, 1)],
        ]
        assert app._monitor_deauth_remaining == 0
        assert app._monitor_table.deauth_budget_sent == 7

    def test_budget_under_one_per_client_distributes_singles(self, monkeypatch):
        # 3 packets, 2 clients: first cycle 1 each (2 used), background
        # cycle sends the last packet to the first remaining client
        import threading

        import airstrike.__main__ as m
        monkeypatch.setattr(m, "MONITOR_ENFORCE_INTERVAL_SECONDS", 0.01)

        second_cycle_done = threading.Event()
        calls = []

        def fake_send(targets):
            calls.append(targets)
            if len(calls) >= 2:
                second_cycle_done.set()

        app = self._make_app_with_clients(
            [make_client(CLIENT_A), make_client(CLIENT_B)],
            inputs=[lambda: (second_cycle_done.wait(10), "q")[1]],
            confirms=[True],
        )
        app._send_monitor_deauth = fake_send
        app.run_client_monitoring(parse_monitor_command("2[3]"))
        assert calls == [
            [(CLIENT_A, 1), (CLIENT_B, 1)],
            [(CLIENT_A, 1)],
        ]
        assert app._monitor_deauth_remaining == 0
        assert any(
            "budget complete" in i.lower() for i in app.prompts.successes
        )

    def test_exhausted_budget_stops_enforcement_thread(self):
        # 100 packets for 2 clients: the inline first cycle uses the whole
        # budget, so no background enforcement thread is started
        app = self._make_app_with_clients(
            [make_client(CLIENT_A), make_client(CLIENT_B)],
            inputs=["q"],
            confirms=[True],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[100]"))
        app._send_monitor_deauth.assert_called_once_with(
            [(CLIENT_A, 50), (CLIENT_B, 50)]
        )
        assert app._monitor_deauth_remaining == 0
        assert app._monitor_enforcement_thread is None
        assert not app._monitor_enforcement_running
        assert not app._monitor_table.enforcement_active

    def test_manual_d_after_declined_enforcement_reshares_remainder(self):
        # Enforcement declined: manual 'd' sends use the same budget math
        # — 7 packets, 2 clients -> 3 each, then 1 remaining -> 1 packet
        app = self._make_app_with_clients(
            [make_client(CLIENT_A), make_client(CLIENT_B)],
            inputs=["d", "d", "d", "q"],
            confirms=[False, True, True],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[7]"))
        assert app._send_monitor_deauth.call_args_list == [
            call([(CLIENT_A, 3), (CLIENT_B, 3)]),
            call([(CLIENT_A, 1)]),
        ]
        assert app._monitor_deauth_remaining == 0

    def test_manual_d_when_budget_exhausted_shows_info(self):
        app = self._make_app_with_clients(
            [make_client(CLIENT_A), make_client(CLIENT_B)],
            inputs=["d", "d", "q"],
            confirms=[False, True],
        )
        app._send_monitor_deauth = Mock()
        app.run_client_monitoring(parse_monitor_command("2[100]"))
        # First 'd' uses the whole budget; second 'd' is refused
        assert app._send_monitor_deauth.call_count == 1
        assert any(
            "budget exhausted" in i.lower() for i in app.prompts.infos
        )


# ---------------------------------------------------------------------------
# cmd_listwifi routing
# ---------------------------------------------------------------------------

class TestCmdListwifiRouting:
    def test_monitor_command_routes_to_monitoring_session(self, monkeypatch):
        import airstrike.__main__ as m

        app = Mock()
        app.pending_monitor_command = parse_monitor_command("2[1000]")
        app.run_network_discovery.return_value = True

        args = Mock()
        args.kill = False
        args.write = None
        args.channel = None
        args.no_client_scan = False
        args.interface_opt = None
        args.interface_pos = None

        monkeypatch.setattr(m.AirStrikeApp, "__new__", staticmethod(lambda cls: app))
        # Make initialize/detect/setup succeed
        app.initialize.return_value = True
        app.detect_interfaces.return_value = [Mock()]
        app.select_and_setup_interface.return_value = True

        rc = m.cmd_listwifi(args)
        assert rc == 0
        app.run_client_monitoring.assert_called_once_with(app.pending_monitor_command)
        app.run_client_discovery.assert_not_called()

    def test_plain_selection_routes_to_client_discovery(self, monkeypatch):
        import airstrike.__main__ as m

        app = Mock()
        app.pending_monitor_command = None
        app.run_network_discovery.return_value = True
        app.initialize.return_value = True
        app.detect_interfaces.return_value = [Mock()]
        app.select_and_setup_interface.return_value = True

        args = Mock()
        args.kill = False
        args.write = None
        args.channel = None
        args.no_client_scan = False
        args.interface_opt = None
        args.interface_pos = None

        monkeypatch.setattr(m.AirStrikeApp, "__new__", staticmethod(lambda cls: app))
        rc = m.cmd_listwifi(args)
        assert rc == 0
        app.run_client_discovery.assert_called_once()
        app.run_client_monitoring.assert_not_called()

    def test_monitor_command_ignores_no_client_scan_flag(self, monkeypatch):
        import airstrike.__main__ as m

        app = Mock()
        app.pending_monitor_command = parse_monitor_command("2[1000] --protect 11:22:33:44:55:66")
        app.run_network_discovery.return_value = True
        app.initialize.return_value = True
        app.detect_interfaces.return_value = [Mock()]
        app.select_and_setup_interface.return_value = True

        args = Mock()
        args.kill = False
        args.write = None
        args.channel = None
        args.no_client_scan = True  # must not skip an explicit monitoring command
        args.interface_opt = None
        args.interface_pos = None

        monkeypatch.setattr(m.AirStrikeApp, "__new__", staticmethod(lambda cls: app))
        rc = m.cmd_listwifi(args)
        assert rc == 0
        app.run_client_monitoring.assert_called_once()


# ---------------------------------------------------------------------------
# No-argument interactive menu
# ---------------------------------------------------------------------------

class TestInteractiveMenu:
    def test_menu_routes_choice_1_to_listwifi(self, monkeypatch):
        import airstrike.__main__ as m

        dispatched = []
        monkeypatch.setattr(
            m, "cmd_listwifi", lambda args: dispatched.append(args) or 0
        )
        monkeypatch.setattr(
            m, "cmd_listhosts", lambda args: pytest.fail("listhosts must not run")
        )
        # Feed "1" as the console input
        monkeypatch.setattr(
            m.Console, "input", lambda self, *a, **k: "1"
        )

        rc = m.cmd_interactive_menu()
        assert rc == 0
        assert len(dispatched) == 1
        assert dispatched[0].command == "listwifi"

    def test_menu_routes_choice_2_to_listhosts(self, monkeypatch):
        import airstrike.__main__ as m

        dispatched = []
        monkeypatch.setattr(
            m, "cmd_listhosts", lambda args: dispatched.append(args) or 0
        )
        monkeypatch.setattr(
            m, "cmd_listwifi", lambda args: pytest.fail("listwifi must not run")
        )
        monkeypatch.setattr(
            m.Console, "input", lambda self, *a, **k: "2"
        )

        rc = m.cmd_interactive_menu()
        assert rc == 0
        assert len(dispatched) == 1
        assert dispatched[0].command == "listhosts"

    def test_menu_quit_returns_zero(self, monkeypatch):
        import airstrike.__main__ as m

        monkeypatch.setattr(
            m, "cmd_listwifi", lambda args: pytest.fail("must not dispatch")
        )
        monkeypatch.setattr(
            m, "cmd_listhosts", lambda args: pytest.fail("must not dispatch")
        )
        monkeypatch.setattr(m.Console, "input", lambda self, *a, **k: "q")

        assert m.cmd_interactive_menu() == 0

    def test_menu_reprompts_on_invalid_then_accepts(self, monkeypatch):
        import airstrike.__main__ as m

        dispatched = []
        monkeypatch.setattr(
            m, "cmd_listwifi", lambda args: dispatched.append(args) or 0
        )
        monkeypatch.setattr(
            m, "cmd_listhosts", lambda args: pytest.fail("must not dispatch")
        )
        answers = iter(["x", "9", "1"])
        monkeypatch.setattr(
            m.Console, "input", lambda self, *a, **k: next(answers)
        )

        rc = m.cmd_interactive_menu()
        assert rc == 0
        assert len(dispatched) == 1

    def test_menu_ctrl_c_exits_cleanly(self, monkeypatch):
        import airstrike.__main__ as m

        monkeypatch.setattr(
            m, "cmd_listwifi", lambda args: pytest.fail("must not dispatch")
        )
        monkeypatch.setattr(
            m, "cmd_listhosts", lambda args: pytest.fail("must not dispatch")
        )

        def raise_interrupt(self, *a, **k):
            raise KeyboardInterrupt

        monkeypatch.setattr(m.Console, "input", raise_interrupt)
        assert m.cmd_interactive_menu() == 0

    def test_main_without_command_shows_menu(self, monkeypatch):
        import airstrike.__main__ as m

        monkeypatch.setattr("sys.argv", ["airstrike"])
        called = []
        monkeypatch.setattr(
            m, "cmd_interactive_menu", lambda: called.append(True) or 0
        )
        assert m.main() == 0
        assert called
