"""Tests for the client-monitoring live display (ClientMonitorTable)."""

import io
from datetime import datetime

from rich.console import Console

from airstrike.core.client_monitor import (
    MonitoredClient,
    STATUS_PROTECTED,
    STATUS_UNAPPROVED,
    STATUS_TARGET,
    STATUS_APPROVED,
    STATUS_OFFLINE,
)
from airstrike.ui.monitor_table import ClientMonitorTable
from airstrike.parsers.airodump_parser import Client, Network


AP_BSSID = "AA:BB:CC:DD:EE:FF"
CLIENT_A = "11:22:33:44:55:66"
CLIENT_B = "22:33:44:55:66:77"
NOW_DT = datetime(2026, 1, 1, 12, 0, 0)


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


def make_client(station_mac):
    return Client(
        station_mac=station_mac,
        bssid=AP_BSSID,
        power=-50,
        packets=10,
        first_seen=NOW_DT,
        last_seen=NOW_DT,
    )


def make_monitor_table(mode="protect", packet_count=1000) -> ClientMonitorTable:
    console = Console(file=io.StringIO(), width=200, force_terminal=False)
    table = ClientMonitorTable(console)
    table.set_session(make_network(), mode, packet_count)
    return table


def render_text(widget: ClientMonitorTable) -> str:
    console = widget.console
    console.print(widget._build_header())
    console.print(widget._build_counters())
    console.print(widget._build_table())
    return console.file.getvalue()


def _counters(entries):
    return {
        "total": len(entries),
        "new": 0,
        "offline": sum(1 for e in entries if e.status == STATUS_OFFLINE),
        "protected": sum(1 for e in entries if e.classification == STATUS_PROTECTED),
        "unapproved": sum(1 for e in entries if e.classification == STATUS_UNAPPROVED),
        "targets": sum(1 for e in entries if e.classification == STATUS_TARGET),
        "approved": sum(1 for e in entries if e.classification == STATUS_APPROVED),
    }


# ---------------------------------------------------------------------------
# Header panel
# ---------------------------------------------------------------------------

class TestHeader:
    def test_shows_ap_context_and_mode(self):
        widget = make_monitor_table(mode="protect")
        text = render_text(widget)
        assert "TestNet" in text
        assert AP_BSSID in text
        assert "6" in text  # channel
        assert "PROTECT" in text

    def test_budget_labelled_awaiting_before_any_transmission(self):
        widget = make_monitor_table(packet_count=1000)
        text = render_text(widget)
        assert "0/1000 transmitted" in text
        assert "awaiting" in text

    def test_budget_label_counts_transmitted_packets(self):
        widget = make_monitor_table(packet_count=1000)
        widget.add_deauth_sent(200)
        text = render_text(widget)
        assert "200/1000 transmitted" in text
        assert "not transmitted" not in text

    def test_budget_label_shows_complete_when_exhausted(self):
        widget = make_monitor_table(packet_count=100)
        widget.add_deauth_sent(100)
        text = render_text(widget)
        assert "100/100 transmitted" in text
        assert "complete" in text

    def test_budget_label_shows_enforcing_state(self):
        widget = make_monitor_table(packet_count=200)
        widget.set_enforcement(True)
        widget.add_deauth_sent(66)
        text = render_text(widget)
        assert "66/200 transmitted" in text
        assert "enforcing" in text

    def test_default_packet_count_displayed(self):
        widget = make_monitor_table(mode="deauth", packet_count=1)
        text = render_text(widget)
        assert "0/1 transmitted" in text


# ---------------------------------------------------------------------------
# Counters per mode
# ---------------------------------------------------------------------------

class TestCounters:
    def test_protect_mode_shows_protected_and_unapproved(self):
        widget = make_monitor_table(mode="protect")
        entries = [
            MonitoredClient(client=make_client(CLIENT_A), classification=STATUS_PROTECTED, status=STATUS_PROTECTED),
            MonitoredClient(client=make_client(CLIENT_B), classification=STATUS_UNAPPROVED, status=STATUS_UNAPPROVED),
        ]
        widget.update_entries(entries, _counters(entries))
        text = render_text(widget)
        assert "Protected: 1" in text
        assert "Unapproved: 1" in text
        assert "Total: 2" in text
        # Deauth-mode counters must not appear in protect mode
        assert "Targets:" not in text
        assert "Approved:" not in text

    def test_deauth_mode_shows_targets_and_approved(self):
        widget = make_monitor_table(mode="deauth")
        entries = [
            MonitoredClient(client=make_client(CLIENT_A), classification=STATUS_TARGET, status=STATUS_TARGET),
            MonitoredClient(client=make_client(CLIENT_B), classification=STATUS_APPROVED, status=STATUS_APPROVED),
        ]
        widget.update_entries(entries, _counters(entries))
        text = render_text(widget)
        assert "Targets: 1" in text
        assert "Approved: 1" in text
        # Protect-mode counters must not appear in deauth mode
        assert "Protected:" not in text
        assert "Unapproved:" not in text

    def test_all_mode_shows_unapproved_only(self):
        widget = make_monitor_table(mode="all")
        entries = [
            MonitoredClient(client=make_client(CLIENT_A), classification=STATUS_UNAPPROVED, status=STATUS_UNAPPROVED),
        ]
        widget.update_entries(entries, _counters(entries))
        text = render_text(widget)
        assert "Unapproved: 1" in text
        assert "Protected:" not in text
        assert "Targets:" not in text
        assert "Approved:" not in text

    def test_new_counter_displayed(self):
        widget = make_monitor_table(mode="all")
        counters = {"total": 1, "new": 1, "offline": 0, "protected": 0,
                    "unapproved": 1, "targets": 0, "approved": 0}
        widget.update_entries([], counters)
        text = render_text(widget)
        assert "New: 1" in text


# ---------------------------------------------------------------------------
# Client table
# ---------------------------------------------------------------------------

class TestClientTableDisplay:
    def make_widget_with_entries(self, mode="protect"):
        widget = make_monitor_table(mode=mode)
        entries = [
            MonitoredClient(client=make_client(CLIENT_A), classification=STATUS_PROTECTED, status=STATUS_PROTECTED),
            MonitoredClient(client=make_client(CLIENT_B), classification=STATUS_UNAPPROVED, status=STATUS_OFFLINE),
        ]
        widget.update_entries(entries, _counters(entries))
        return widget

    def test_status_column_values(self):
        text = render_text(self.make_widget_with_entries())
        assert "PROTECTED" in text
        assert "OFFLINE" in text

    def test_client_details_preserved(self):
        text = render_text(self.make_widget_with_entries())
        assert CLIENT_A in text
        assert CLIENT_B in text
        assert "12:00:00" in text  # first/last seen
        assert "-50" in text       # power

    def test_empty_table_placeholder(self):
        widget = make_monitor_table()
        text = render_text(widget)
        assert "—" in text

    def test_session_hint_by_mode(self):
        widget = make_monitor_table(mode="deauth")
        assert "d=send deauth" in widget.session_hint()
        widget = make_monitor_table(mode="protect")
        assert "d=send deauth" not in widget.session_hint()
        assert "d=deauth unapproved" in widget.session_hint()
        assert "q=stop" in widget.session_hint()
        widget = make_monitor_table(mode="all")
        assert "d=deauth unapproved" in widget.session_hint()

    def test_render_smoke(self):
        widget = self.make_widget_with_entries()
        widget.render()  # must not raise
